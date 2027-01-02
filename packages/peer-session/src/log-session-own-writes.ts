import { perfCount, type PrincipalId, ROOT_TOPIC, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { EntryStatement, LogEntry } from '@chronolog/kernel'
import { credentialNote, credentialOf } from './authority-credentials.js'
import { factsNamedIn } from './authority-registers.js'
import { isJoined } from './authority-asked.js'
import { type KeptEntry, keptEntry } from './entry-log.js'
import { DEFAULT_SETTLEMENT } from './log-anchors.js'
import { LATE_HOLD_MS, type OwnStanding, type OwnWrite, writesFollowing } from './log-late-writes.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { commandTopics } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionGuests } from './log-session-guests.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import type { SessionRewriting } from './log-session-rewriting.js'
import type { SessionStatus } from './log-session-status.js'
import type { LoadedSessionState, StoredOutboxItem, StoredRefusal } from './log-session-store.js'
import type { SessionSyncing } from './log-session-syncing.js'
import type { SessionTimes } from './log-session-times.js'
import type { PendingOutboxItem } from './log-session-types.js'

/** So long after its date a write that waited here is taken for one that may be late by now: what the voters said is read before it goes out. One from before this device was last away is so once the voters may have closed past it. */
const STALE_MS = 10_000

/** The longest a timer can wait. */
/** How long a checkpoint that would replace a domain's base waits for this device's own writes behind its cut (`settleOwnWrites`). */
const OWN_WRITES_WAIT_MS = 60_000

export const NO_IDS: ReadonlySet<string> = new Set()

const NO_TIMES: ReadonlySet<number> = new Set()

/** What `SessionOwnWrites` uses of the session. */
export interface SessionOwnWritesParts extends Pick<SessionBase, 'entries' | 'genesis' | 'identity' | 'now' | 'store' | 'votes'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'hostNow_' | 'online'>
  readonly guests: Pick<SessionGuests, 'allowance_' | 'guestAllowance' | 'guestCredential_'>
  readonly claims: Pick<SessionClaims, 'due_'>
  readonly outbox: Pick<SessionOutbox, 'pendingOutbox_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly lanes: Pick<SessionBatchLanes, 'laneRuntime_'>
  readonly decisions: Pick<SessionDecisions, 'authorityFinal_' | 'byDomain_' | 'held_' | 'sequencePolicy_' | 'settlement_' | 'workedOut_'>
  readonly status: Pick<SessionStatus, 'factStatus'>
  readonly rewriting: Pick<SessionRewriting, 'scheduleRequeue_' | 'superseded_' | 'writeLateAgain'>
  readonly times: Pick<SessionTimes, 'easeMargin_' | 'nextTime_'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine_'>
  readonly earlier: Pick<SessionOwnBases, 'startedOwn_'>
  readonly peers: Pick<SessionPeerAccess, 'emitPeerFacts_'>
  readonly sync: Pick<SessionSyncing, 'pullVotes_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines_' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'whileOpen_'>
}

/** This device's own writes until they are decided: which wait, which are refused, which came too late. */
export class SessionOwnWrites {
  readonly #parts: SessionOwnWritesParts

  constructor(parts: SessionOwnWritesParts) {
    this.#parts = parts
  }

  /** This device's entries by the request they carry (`ownEntryFor`, `revisedWrite`): several where one was written again. */
  readonly #ownRequests = new Map<string, Map<string, { readonly domain: string; readonly t: number }>>()

  noteOwnRequest_(domain: string, { id, by, head, request }: LogEntry): void {
    if (request === null || by !== this.#parts.identity.id) return
    const own = { domain, t: head.at! }, entries = this.#ownRequests.get(request.id)
    if (entries === undefined) this.#ownRequests.set(request.id, new Map([[id, own]]))
    else entries.set(id, own)
  }

  /** The entries held that this device signed for `request`, in `domain` or anywhere. */
  #ownEntriesOf(request: string | undefined, domain?: string): { readonly factId: string; readonly domain: string; readonly t: number }[] {
    const entries = request === undefined ? undefined : this.#ownRequests.get(request)
    if (entries === undefined) return []
    for (const [id, own] of entries) if (this.#parts.entries.known.get(own.domain)?.has(id) !== true) entries.delete(id)
    return [...entries].flatMap(([factId, own]) => domain === undefined || own.domain === domain ? [{ factId, ...own }] : [])
  }

  /**
   * The newest entry this device holds that it signed for `request` (`EntryRequest.id`, the
   * caller's operation id), or null. A write is stored before its operation record is (the
   * app's index): one stored when the page closed between the two has no record, and a retry under
   * its operation id finds it here instead of signing the request a second time. The index is kept
   * as entries are first held, whichever way they come (restored, authored, pulled, a sibling tab's
   * through the shared store, a peer's), and one from before this device's own base stands in its
   * store by that id: one lookup, never a scan.
   */
  async ownEntryFor(request: string): Promise<{ readonly domain: string; readonly entry: LogEntry } | null> {
    const found = this.#ownEntriesOf(request).reduce<{ readonly domain: string; readonly factId: string; readonly t: number } | null>((newest, f) => newest === null || f.t >= newest.t ? f : newest, null)
    const own = found === null ? this.#parts.earlier.startedOwn_.size === 0 ? null : await this.#parts.store?.ownEntryFor(request) ?? null
      : { domain: found.domain, entry: this.#parts.entries.known.get(found.domain)!.get(found.factId)! }
    return own === null || this.refusedWrites_.has(own.entry.id) ? null : own
  }

  /**
   * What the log's administrators took back in `domain`, as far as the authority is final: ids of withdrawn and
   * of hidden entries, whether this device ever held them or not. For whoever keeps a copy of
   * `finalCommands`: a withdrawn entry is in that list no more, so its row has to go by this one, also after
   * a long time away. A private domain's entry may stand here by its entry's id alone (`StoredLogEntry.entryFactId`)
   * where neither this device nor the administrator's held it.
   */
  takenBack(name = ROOT_TOPIC): { readonly withdrawn: ReadonlySet<string>; readonly hidden: ReadonlySet<string> } {
    const domain = this.#parts.domains.domainOf(name)
    this.#parts.life.assertOpen_()
    if (!this.#parts.domains.specs_.has(domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const view = this.#parts.authority.view_, cut = this.#parts.decisions.authorityFinal_()
    if (view === null || cut < view.startsAtMs) return { withdrawn: new Set(), hidden: new Set() }
    const { withdrawn, hidden } = view.registersAt(cut), known = this.#parts.entries.known.get(domain)
    const named = (keys: ReadonlyMap<string, unknown>) => {
      const ids = new Set(factsNamedIn(keys, domain))
      if (ids.size > 0) for (const id of known?.keys() ?? []) if (this.#parts.entries.outerIds(domain, id).some(alias => ids.has(alias))) ids.add(id)
      return ids
    }
    return { withdrawn: named(withdrawn), hidden: named(hidden) }
  }

  /** Why `factId` does not count, if it is refused: by the service, as late, or since the log withdrew it. */
  refusalOf(factId: string): { readonly domain: string; readonly code: string; readonly reason?: string } | undefined {
    const refused = this.refusedWrites_.get(factId)
    if (refused !== undefined) return refused
    for (const [domain, facts] of this.#parts.entries.known) if (facts.has(factId) && this.withdrawal(domain, factId) === 'final') return { domain, code: 'withdrawn', reason: 'the log withdrew it' }
    // Refused as late by its domain's signers, or as dated before the log's genesis (docs/FINALITY.md): it never enters the log
    for (const domain of this.#parts.decisions.byDomain_.keys()) {
      if (this.#parts.decisions.workedOut_(domain)?.decisions.get(factId) !== 'refused') continue
      const entry = this.#parts.decisions.held_(domain)?.get(factId)
      if (entry !== undefined && entry.head.at! < this.#parts.genesis.createdAtMs) {
        return { domain, code: 'before_genesis', reason: 'authored before the log was created' }
      }
      return { domain, code: 'late', reason: 'authored before a closed window' }
    }
    return undefined
  }

  readonly refusedWrites_ = new Map<string, { readonly domain: string; readonly code: string; readonly reason?: string; readonly commandId?: string }>()

  /** Only this device's command entries. Retries keep the first clock time, explicit dates stay fixed. */
  readonly origins_ = new Map<string, number | null>()
  /**
   * Per domain, this device's writes whose signers have not decided them yet (written here, or read
   * back from this device's store): what `sweepOwnWrites` looks at after a fold, instead of every
   * decision of the domain.
   */
  readonly ownUndecided_ = new Map<string, Set<string>>()

  /**
   * This device's writes in `domain` dated at or before `throughMs` that are not settled: unsent,
   * sent and not decided by the signers yet, or to be written again (`againAt`).
   */
  #ownUnsettled(domain: string, throughMs: number): Map<string, LogEntry> {
    const facts = this.#parts.entries.known.get(domain), decided = this.#parts.decisions.byDomain_.get(domain)?.decisions
    const out = new Map<string, LogEntry>()
    const note = (id: string) => {
      const entry = facts?.get(id)
      // The service refused it for good: its entry is gone already
      if (entry === undefined || entry.head.at! > throughMs) return
      // Settled before the base was installed (an entry with a hidden time is read again all the same)
      if (this.behindBase_(domain, entry)) return
      if (decided?.has(id) === true && this.againAt_(domain, id) === null) return
      out.set(id, entry)
    }
    for (const id of this.ownUndecided_.get(domain) ?? []) note(id)
    for (const item of this.#parts.outbox.pendingOutbox_) if (item.domain === domain && commandTopics(item.entry).length > 0) note(item.factId)
    return out
  }

  /**
   * How many writes of this device are to be written again (`againAt`) and have left the outbox: no other device has them in
   * the state yet.
   */
  get rewritesDue(): number {
    const due = new Set<string>()
    for (const [domain, ids] of this.ownUndecided_) for (const id of ids) if (this.againAt_(domain, id) !== null) due.add(id)
    for (const item of this.#parts.outbox.pendingOutbox_) due.delete(item.factId)
    return due.size
  }

  /** Whether a write of this device in `domain` dated at or before `throughMs` is not settled yet (`settleOwnWrites`). */
  hasOwnUndecided(name: string, throughMs = Number.POSITIVE_INFINITY): boolean {
    const domain = this.#parts.domains.domainOf(name)
    return this.#ownUnsettled(domain, throughMs).size > 0
  }

  /** Whether `entry` is dated at or before the cut of the checkpoint `domain` started from. */
  behindBase_(domain: string, entry: LogEntry): boolean {
    const base = this.#parts.bases.checkpointBases_.get(domain)
    return base !== undefined && entry.head.at! <= base.throughMs
  }

  /** Per domain, since when a checkpoint waits for this device's own writes (`settleOwnWrites`). */
  readonly #settlingSince = new Map<string, number>()

  /**
   * Before a checkpoint through `throughMs` replaces `domain`'s base, and with it every entry behind
   * its cut: find out what became of this device's own writes there, and write again those that came
   * too late. The signers' statements alone decide that, and the service keeps them when it drops
   * the bodies before a checkpoint, so this also works for a device behind the kept history. A write
   * they took is in the checkpoint's state. One refused as late is written again on the state held
   * now (`SessionRewriting.#requeueNow`), so it is stored under its new time before the old entry goes. False when
   * that is not done yet: the base stays, and the next sync goes on.
   *
   * It never waits for good, since a device behind the kept history can go on only from the
   * checkpoint: a write still open after `OWN_WRITES_WAIT_MS` (no key to send it, a signer that
   * signed two chains, a program that does not load) is kept in the store, outside the fold, and
   * reads as refused (`refusalOf`), so the person hears of it. It is not written again by itself:
   * it may be in the checkpoint's state, and would count twice.
   */
  settleOwnWrites(name: string, throughMs: number): Promise<boolean> {
    const domain = this.#parts.domains.domainOf(name)
    return this.#parts.life.whileOpen_(async () => {
      const done = (): true => { this.#settlingSince.delete(domain); return true }
      if (!this.hasOwnUndecided(domain, throughMs)) return done()
      await this.#parts.sync.pullVotes_(domain)
      await this.#parts.folding.rebuildDomainEngine_(domain)
      await this.#parts.rewriting.writeLateAgain({ domain, throughMs })
      const open = this.#ownUnsettled(domain, throughMs)
      if (open.size === 0) return done()
      const since = this.#settlingSince.get(domain) ?? this.#parts.now()
      this.#settlingSince.set(domain, since)
      if (this.#parts.now() - since < OWN_WRITES_WAIT_MS) return false
      for (const [id, entry] of open) {
        this.keepRefusal_(domain, id, entry, this.refusalOf(id) ?? { code: 'undetermined', reason: 'the log went on from a later state before its signers decided this write; it may be in it' })
        this.ownUndecided_.get(domain)?.delete(id)
        this.#leaveOutbox(id)
        this.#parts.entries.forget(domain, this.#parts.entries.rows(domain, id).map(row => row.copy))
        perfCount('session.ownWrite.refused:undetermined')
      }
      return done()
    })
  }

  /** Whether a checkpoint waits for this device's own writes in `domain` (`settleOwnWrites`). */
  settlesOwnWrites(domain: string): boolean {
    return this.#settlingSince.has(domain)
  }

  /** Whether a checkpoint waits for this device's own writes (`settleOwnWrites`): time alone may end that, and no notice says so. */
  get settlingOwnWrites(): boolean {
    return this.#settlingSince.size > 0
  }

  /** When (`now`) the next of those waits ends, decided or not. Null: none has its end ahead. */
  get ownWritesDueAt(): number | null {
    const now = this.#parts.now(), ahead = [...this.#settlingSince.values()].map(since => since + OWN_WRITES_WAIT_MS).filter(due => due > now)
    return ahead.length === 0 ? null : Math.min(...ahead)
  }

  /** Only `domains` still have a checkpoint to take: no other one waits (none is offered for it any more, or it could not be read). */
  settlingOnly(domains: ReadonlySet<string>): void {
    for (const domain of this.#settlingSince.keys()) if (!domains.has(domain)) this.#settlingSince.delete(domain)
  }

  #leaveOutbox(factId: string): void {
    const at = this.#parts.outbox.pendingOutbox_.findIndex(item => item.factId === factId)
    if (at < 0) return
    this.#parts.outbox.pendingOutbox_.splice(at, 1)
    this.#parts.store?.deleteOutbox(factId)
  }

  /** The first copy held of an entry. */
  rowOf_(domain: string, factId: string): KeptEntry { return this.#parts.entries.rows(domain, factId)[0]! }

  /** Remember a refusal past its entry, which a later checkpoint takes the place of; also after a restart. */
  keepRefusal_(domain: string, factId: string, entry: LogEntry, refusal: { readonly code: string; readonly reason?: string }): void {
    const { code, reason } = refusal
    this.refusedWrites_.set(factId, { domain, code, ...(reason !== undefined ? { reason } : {}), commandId: entry.request!.id })
    this.#parts.store?.putRefusal({ domain, factId, row: this.rowOf_(domain, factId), code, ...(reason !== undefined ? { reason } : {}) })
  }

  /** Keep why this device's writes of `domain` at or before `throughMs` were refused (`refusalOf`), before their entries go. */
  keepRefusals_(domain: string, throughMs: number): void {
    for (const [id, entry] of this.#parts.entries.known.get(domain) ?? []) {
      if (entry.head.at! > throughMs || !this.origins_.has(id)) continue
      const refusal = this.refusalOf(id)
      if (refusal !== undefined) this.keepRefusal_(domain, id, entry, refusal)
      // One written again under a new time need not go out any more
      this.#leaveOutbox(id)
    }
  }

  noteOwnWrite_(domain: string, factId: string, origin: number | null): void {
    this.origins_.set(factId, origin)
    // The authority's entries are not written again; their own paths answer for them
    if (domain === AUTHORITY_DOMAIN) return
    let ids = this.ownUndecided_.get(domain)
    if (ids === undefined) this.ownUndecided_.set(domain, ids = new Set())
    ids.add(factId)
  }

  /**
   * Whether this device's write `factId` of `domain`, refused by its signers, is written again
   * (`SessionRewriting.#requeueNow`): refused as late (not dated before the log's genesis), dated by the clock (not
   * at a time asked for) and not written again yet. A write that reached the signers after they closed its
   * date (a device offline, slow or loaded) is the user's still: it is dated anew, as often as it takes, unless it would
   * undo a newer write of this device (`SessionRewriting.#undoesNewer`, asked before it is written).
   */
  lateRewritable_(domain: string, factId: string): boolean {
    const entry = this.#parts.entries.known.get(domain)?.get(factId)
    return entry !== undefined && (this.#parts.decisions.byDomain_.get(domain)?.decisions.get(factId) === 'refused' || this.madeWhileOut_(domain, entry)) && this.movable_(domain, factId)
  }

  /**
   * From when on this device's write `factId` of `domain`, which the fold here refuses as past the limit for guests, isn't past it any more, or null: it
   * isn't refused for that, or it stays so. Sent where nothing ever becomes final, it stays: it could count after all, and then twice.
   */
  pastLimit_(domain: string, factId: string): number | null {
    const again = /^GUEST_LIMIT:(\d+)$/u.exec(this.#parts.domains.engines_.get(domain)?.ahead.getOutcome(factId, 0)?.reason ?? '')?.[1]
    if (again === undefined || this.#parts.decisions.byDomain_.get(domain)?.decisions.get(factId) === 'refused' || (!this.unsent_.has(factId) && this.#parts.decisions.settlement_(domain) === null && this.#parts.decisions.sequencePolicy_(domain) === undefined)) return null
    return this.movable_(domain, factId) ? Number(again) : null
  }

  /**
   * From when on this device can write in `domain` what `entry` says, under the sign-in it was written with and its own date, or with `anew` dated now: 0 now,
   * `Infinity` once its author signs in again, or may write here again after their right has ended by the clock.
   */
  #mayWriteFrom(domain: string, entry: LogEntry, anew = false): number {
    const { credential } = this.signInOf_(entry), allowance = this.#parts.guests.allowance_(domain, credential)
    if (allowance === null) return this.#writeEnded(domain, entry, anew ? this.#parts.times.nextTime_(domain) : entry.head.at!, anew) ? Number.POSITIVE_INFINITY : 0
    // It was written in somebody's name, and isn't sent as nobody's where anyone may write
    if (credential !== null && (allowance === 'none' || credential.expiresAtMs < this.#parts.times.nextTime_(domain))) return Number.POSITIVE_INFINITY
    // A power that is gone comes back by nothing its author does: written again, it says so
    return allowance === 'none' || allowance.left > 0 ? 0 : allowance.again
  }

  /** Whether its author's right to write `entry` had ended by the clock before `atMs` (`LogAuthorityView.writeEnded`). Where the program decides who may, there is no such right. */
  #writeEnded(domain: string, entry: LogEntry, atMs: number, known = false): boolean {
    const view = this.#parts.authority.view_
    return view !== null && isJoined(view.latest().registers, this.#parts.identity.id) && view.writeEnded(this.#parts.identity.id, domain, atMs, known) && !view.latest().registers.programsDecide(domain, commandTopics(entry))
  }

  /** The sign-in that `entry` goes out with when it is written again: this device's present one, where that is the same account's. */
  signInOf_(entry: LogEntry): { readonly credential: ReturnType<typeof credentialOf>; readonly notes: readonly EntryStatement[] } {
    const written = credentialOf(entry), now = this.#parts.guests.guestCredential_, { notes } = entry
    if (written === null || now === null || now.accountId !== written.accountId) return { credential: written, notes }
    return { credential: { accountId: now.accountId, ...now.attestation }, notes: notes.map(note => note.relation === 'credential' ? credentialNote(now.accountId, now.attestation) : note) }
  }

  /**
   * When this device's write `factId` is written again, dated by then, with the same request id: 0 now, a time, `Infinity` once something else has
   * happened, null never. A late one, and one past the limit for guests, waits until its author can write again (`#mayWriteFrom`). If the device didn't
   * know of the others' writes and sent one past the limit, it waits before that until its refusal is final and it can't count any more. So nobody has to come back and write anything anew, and nothing counts twice. `throughMs`: a checkpoint through it takes the
   * place of the entries before.
   */
  againAt_(domain: string, factId: string, throughMs = Number.NEGATIVE_INFINITY): number | null {
    const late = this.lateRewritable_(domain, factId)
    if (!late && this.pastLimit_(domain, factId) === null) return null
    // Somebody has it, and it may count after all
    if (!late && !this.unsent_.has(factId) && this.#parts.status.factStatus(domain, factId) !== 'final') return Number.POSITIVE_INFINITY
    const entry = this.#parts.entries.known.get(domain)!.get(factId)!
    return entry.head.at! <= throughMs ? 0 : this.#mayWriteFrom(domain, entry, true)
  }

  /**
   * What this device's write `factId` waits for until it is written again, where its author has to know: the next window for guests, a new sign-in, that
   * somebody lets them write here again, since their right has ended by the clock, or the word of the signers on a later write of this device (`voters`).
   */
  waitsFor(factId: string): { readonly reason: 'guest-limit'; readonly againMs: number } | { readonly reason: 'sign-in' | 'right-ended' | 'voters' } | null {
    const domain = [...this.ownUndecided_].find(([, ids]) => ids.has(factId))?.[0]
    if (domain === undefined) return null
    const past = this.pastLimit_(domain, factId), late = this.lateRewritable_(domain, factId)
    if (past === null && !late) return null
    const entry = this.#parts.entries.known.get(domain)!.get(factId)!
    const from = late || this.unsent_.has(factId) || this.#parts.status.factStatus(domain, factId) === 'final' ? this.#mayWriteFrom(domain, entry, true) : past!
    return from === Number.POSITIVE_INFINITY ? { reason: this.#parts.guests.allowance_(domain, this.signInOf_(entry).credential) === null ? 'right-ended' : 'sign-in' } : past === null && from === 0 ? (this.ownWritesAfter_(domain, factId).some(w => w.standing === 'out') ? { reason: 'voters' } : null) : { reason: 'guest-limit', againMs: Math.max(from, past ?? 0) }
  }

  /** Writes of the outbox that no sync moves (`waitsFor`). */
  get waitingCount(): number { return this.#parts.outbox.pendingOutbox_.filter(item => ![undefined, 'voters'].includes(this.waitsFor(item.factId)?.reason)).length }

  /**
   * Whether a certificate held here names `factId`: nobody refuses it or lets it go then. Also one of a batch that the log didn't go on from, whose
   * entries may still get another place.
   */
  isOrdered_(domain: string, factId: string): boolean { return this.#parts.lanes.laneRuntime_?.runtime.names(domain, factId) === true }

  /** Whether this device's write `factId` can be written again at all. */
  movable_(domain: string, factId: string): boolean {
    if (this.origins_.get(factId) == null || this.#parts.rewriting.superseded_.has(factId) || this.refusedWrites_.has(factId)) return false
    // What the log withdrew does not come back under another id
    if (this.withdrawal(domain, factId) === 'final') return false
    const facts = this.#parts.entries.known.get(domain)
    const entry = facts?.get(factId)
    if (facts === undefined || entry === undefined) return false
    // A write of commands (an entry of claims alone is made again by its derivations) that this device alone can sign: whoever signs along signs its id
    if (entry.by !== this.#parts.identity.id || commandTopics(entry).length === 0 || entry.takes !== null || entry.along.length > 0) return false
    if (entry.head.at! < this.#parts.genesis.createdAtMs) return false
    return this.revisedWrite(factId) === undefined
  }

  /** Whether this device wrote `entry` when its person's right to had ended by the clock, and gave it to nobody: dated then it can't count, so it is written again. */
  madeWhileOut_(domain: string, entry: LogEntry): boolean {
    return entry.head.at !== null && this.unsent_.has(entry.id) && this.#parts.status.factStatus(domain, entry.id) !== 'final' && this.#writeEnded(domain, entry, entry.head.at)
  }

  /** Whether the log withdrew `factId` of `domain`: `open` while its signers may still refuse the withdrawal. */
  withdrawal(name: string, factId: string): 'none' | 'open' | 'final' {
    const domain = this.#parts.domains.domainOf(name)
    const view = this.#parts.authority.view_
    if (view === null || !view.withdrawn(domain, factId)) return 'none'
    return view.withdrawn(domain, factId, this.#parts.decisions.authorityFinal_()) ? 'final' : 'open'
  }

  /** This device's stored writes nobody was given yet, by domain (`StoredOutboxItem.unsent`), a sibling tab's too. */
  readonly unsent_ = new Map<string, string>()
  /** Writes of this device that came back from the service or a link: somebody else holds them. */
  readonly #heldElsewhere = new Set<string>()
  /** When this device was last away from the service: what is dated before waited for it. */
  awayUntil_ = Number.NEGATIVE_INFINITY

  /** This device was out of its host's reach until then. */
  noteAway_(untilMs: number): void { this.awayUntil_ = untilMs }

  noteHeld_(domain: string, factId: string): void {
    if (!this.origins_.has(factId) || this.#heldElsewhere.has(factId)) return
    this.#heldElsewhere.add(factId)
    if (this.heldBack_.has(domain)) this.#parts.rewriting.scheduleRequeue_()
  }

  /** Whether this device keeps a write of `domain` made now to itself for now: marked so, it can still move. */
  writesUnsent_(domain: string, entry: LogEntry): boolean {
    const { id: factId, head } = entry
    this.unsent_.set(factId, domain)
    if (this.#mayWriteFrom(domain, entry) > 0) return true
    if (this.#parts.host.host === null || !this.#parts.host.online || !this.#parts.host.at_.answers || this.#heldBackTimes(domain).has(head.at!)) return true
    this.unsent_.delete(factId)
    return false
  }

  /** Whether an outbox item had waited so long at `at` that its signers may well have closed its date. Asking first only saves sending it in vain. */
  agedAt_(item: PendingOutboxItem, at: number): boolean {
    return this.origins_.get(item.factId) != null && this.aged_(item.domain, item.entry.head.at!, at)
  }

  aged_(domain: string, t: number, at: number): boolean {
    const policy = this.#parts.decisions.settlement_(domain) ?? this.#parts.decisions.sequencePolicy_(domain)
    return policy != null && t + (t < this.awayUntil_ ? Math.min(policy.quietMs, STALE_MS) : STALE_MS) <= at
  }

  /** Where this device's write stands (`OwnStanding`), or null: refused for good, it is none any more. */
  #standingOf(domain: string, factId: string, entry: LogEntry, queued: ReadonlySet<string>): OwnStanding | null {
    if (this.refusedWrites_.has(factId) || this.#parts.rewriting.superseded_.has(factId)) return null
    // Taken back for good, or perhaps: what the log withdrew must not come back under another id
    const withdrawal = this.withdrawal(domain, factId)
    if (withdrawal !== 'none') return withdrawal === 'final' ? null : 'out'
    const decision = this.#parts.decisions.byDomain_.get(domain)?.decisions.get(factId)
    if (decision === 'refused') return this.lateRewritable_(domain, factId) ? 'free' : null
    if (!this.unsent_.has(factId) && this.againAt_(domain, factId) === 0) return 'free'
    if (decision === 'accepted' || this.origins_.get(factId) == null) return 'taken'
    // Listed in a vote of this device's own, its id went out
    if (this.unsent_.has(factId) && !this.copiesOf_(domain, [factId]).some(copy => this.#parts.votes.held_(domain)?.listedBy(this.#parts.votes.self_, copy) === true)) return 'free'
    // An order's window says that it is in time. A voter's word is known only once it is given
    const windowMs = this.#parts.decisions.sequencePolicy_(domain)?.windowMs ?? 0
    return (this.#heldElsewhere.has(factId) || !queued.has(factId)) && entry.head.at! + windowMs > this.#parts.host.hostNow_() ? 'taken' : 'out'
  }

  /** This device's writes made after its write `factId` on its topics, followed from write to write (`writesFollowing`). */
  ownWritesAfter_(domain: string, factId: string): OwnWrite[] {
    const facts = this.#parts.entries.known.get(domain), entry = facts?.get(factId), from = this.origins_.get(factId)
    if (facts === undefined || entry === undefined || from == null) return []
    const own: OwnWrite[] = [], queued = new Set(this.#parts.outbox.pendingOutbox_.map(item => item.factId))
    for (const [id, origin] of this.origins_) {
      const f = facts.get(id), place = origin ?? f?.head.at ?? 0
      if (f === undefined || id === factId || place <= from) continue
      const standing = this.#standingOf(domain, id, f, queued)
      if (standing !== null) own.push({ id, entry: f, place, topics: commandTopics(f), standing })
    }
    return writesFollowing(commandTopics(entry), own)
  }

  /** The write `factId` was written again: it reads as refused, and the new entry stands for it (`revisedWrite`). */
  noteMoved_(domain: string, { id: factId, request }: LogEntry, code: string, reason: string): void {
    this.refusedWrites_.set(factId, { domain, code, reason, commandId: request!.id })
    this.ownUndecided_.get(domain)?.delete(factId)
    const at = this.#parts.outbox.pendingOutbox_.findIndex(item => item.factId === factId)
    if (at >= 0) this.#parts.outbox.pendingOutbox_.splice(at, 1)
  }

  /** Forget an entry of this device nobody was given. */
  forgetOwn_(domain: string, factId: string): void {
    this.#parts.entries.drop(domain, factId)
    this.origins_.delete(factId)
    this.unsent_.delete(factId)
    this.ownUndecided_.get(domain)?.delete(factId)
    const at = this.#parts.outbox.pendingOutbox_.findIndex(item => item.factId === factId)
    if (at >= 0) this.#parts.outbox.pendingOutbox_.splice(at, 1)
  }

  noteUnsent_(outbox: readonly StoredOutboxItem[]): void {
    this.unsent_.clear()
    for (const item of outbox) if (item.row.unsent === true) this.unsent_.set(item.factId, item.domain)
  }

  /** A sibling tab wrote `moved.factId` again: its new entries stand for it here too, and go from here where the old one did. */
  takeMoved_({ domain, factId, row, code, reason = '', movedTo = [] }: StoredRefusal, loaded: LoadedSessionState): boolean {
    const known = this.#parts.entries.known.get(domain)
    const forgotten = known?.has(factId) === true && loaded.domains.get(domain)?.entries.some(e => this.#parts.entries.entry(domain, e.copy)?.id === factId) !== true
    const queued = this.#parts.outbox.pendingOutbox_.some(item => item.factId === factId)
    if (!forgotten && !queued) return false
    this.noteMoved_(domain, keptEntry(row)!, code, reason)
    if (forgotten) this.forgetOwn_(domain, factId)
    for (const item of queued ? loaded.outbox : []) {
      if (!movedTo.includes(item.factId) || this.#parts.outbox.pendingOutbox_.some(i => i.factId === item.factId)) continue
      const entry = keptEntry(item.row)
      if (entry === null) continue
      this.#parts.entries.hold(domain, item.row, entry)
      this.#parts.outbox.pendingOutbox_.push({ ...item, entry })
      const origin = loaded.domains.get(domain)?.origins.get(item.factId)
      if (origin !== undefined) this.noteOwnWrite_(domain, item.factId, origin)
    }
    return true
  }

  // The wait (`log-late-writes.ts`): nothing of it is stored, it follows from the writes themselves

  /** By domain, the writes last found kept back, to be passed on once they are not. */
  readonly heldBack_ = new Map<string, ReadonlySet<string>>()

  /** Since when this session knows a late write nothing is `out` behind: what it rests on may never fold here. */
  readonly #lateSince = new Map<string, number>()

  /**
   * The author times of this device's writes of `domain` kept back now: those past the limit for guests
   * (`againAt`), the late ones not settled yet and those behind them. While a later one may be with somebody, only its signers' decision
   * says whether all can go in their old order. The later ones are kept back for `LATE_HOLD_MS` at most.
   */
  #heldBackTimes(domain: string, note?: (until: number) => void): ReadonlySet<number> {
    const undecided = this.ownUndecided_.get(domain), decisions = this.#parts.decisions.byDomain_.get(domain)?.decisions
    let held: Set<number> | null = null
    const engine = this.#parts.domains.engines_.get(domain)
    for (const id of undecided ?? []) {
      const entry = this.unsent_.has(id) ? this.#parts.entries.known.get(domain)?.get(id) : undefined
      if (entry === undefined) continue
      // One that isn't folded yet waits with those before it
      const at = this.againAt_(domain, id) ?? (engine?.ahead.getOutcome(id, 0) === undefined && decisions?.get(id) !== 'refused' ? this.#mayWriteFrom(domain, entry) : 0)
      if (at === 0 && this.pastLimit_(domain, id) === null) continue
      held ??= new Set()
      held.add(entry.head.at!)
      if (at > 0 && Number.isFinite(at)) note?.(at)
    }
    const late = decisions === undefined || this.#parts.decisions.settlement_(domain) === null ? [] : [...undecided ?? []].filter(id => decisions.get(id) === 'refused')
      .map(id => ({ id, place: this.origins_.get(id) ?? 0 })).sort((x, y) => x.place - y.place)
    // A late one behind an earlier one kept back waits with it, as do those behind both
    const behind = new Set<string>()
    for (const { id } of late) {
      if (behind.has(id)) continue
      // One the log may have withdrawn holds up nothing
      if (!this.lateRewritable_(domain, id) || this.withdrawal(domain, id) !== 'none') continue
      if (!this.#lateSince.has(id)) this.#lateSince.set(id, this.#parts.now())
      const until = this.#lateSince.get(id)! + LATE_HOLD_MS
      held ??= new Set()
      // It counts nowhere any more: nobody is given it
      held.add(this.#parts.entries.known.get(domain)!.get(id)!.head.at!)
      const after = this.ownWritesAfter_(domain, id)
      if (until <= this.#parts.now()) { for (const w of after) behind.add(w.id); continue }
      // Meanwhile it looks again whether its signers have heard that somebody waits
      note?.(Math.min(until, this.#parts.now() + this.patience_(domain)))
      for (const w of after) {
        behind.add(w.id)
        if (w.standing !== 'taken') held.add(w.entry.head.at!)
      }
    }
    return held ?? NO_TIMES
  }

  /** Within what time the signers of `domain` vote on what is new, where they are there. */
  patience_(domain: string): number { const { quietMs, intervalMs } = this.#parts.decisions.settlement_(domain) ?? DEFAULT_SETTLEMENT; return Math.max(quietMs, intervalMs) }

  /** The writes of the outbox no link and no service is given now (`#heldBackTimes`), with the entries that serve them (previews, claims), which carry their dates. */
  heldBackWrites_(domain: string, note?: (until: number) => void): ReadonlySet<string> {
    const times = this.#heldBackTimes(domain, note)
    if (times.size === 0) return NO_IDS
    return new Set(this.#parts.outbox.pendingOutbox_.filter(item => item.domain === domain && times.has(item.entry.head.at!)).map(item => item.factId))
  }

  /** The copies others can get of entries held here. */
  copiesOf_(domain: string, ids: readonly string[]): string[] {
    return ids.flatMap(id => this.#parts.entries.rows(domain, id).flatMap(({ entry, copy }) => entry === undefined ? [] : [copy]))
  }

  /** Pass on what is not kept back any more; true when there was some. */
  releaseHeldBack_(domain: string): boolean {
    const before = this.heldBack_.get(domain)
    let until = Number.POSITIVE_INFINITY
    const held = this.heldBackWrites_(domain, t => { until = Math.min(until, t) })
    if (held.size > 0) this.heldBack_.set(domain, held)
    else this.heldBack_.delete(domain)
    // One domain's may be days away, another's soon
    if (Number.isFinite(until)) this.#parts.claims.due_.in('write again', Math.max(50, until - this.#parts.now()), () => { this.#parts.rewriting.scheduleRequeue_() })
    const free = [...before ?? []].filter(id => !held.has(id) && this.#parts.outbox.pendingOutbox_.some(item => item.factId === id))
    if (free.length > 0) this.#parts.peers.emitPeerFacts_({ domain, copies: this.copiesOf_(domain, free), source: 'author' })
    return free.length > 0
  }

  /**
   * After a fold of `domain`: this device's writes there its signers decided leave `ownUndecided`.
   * Each that is to be written again now is (`againAt`, `SessionRewriting.#requeueNow`); each refused for
   * good is counted once by its code (`session.ownWrite.refused:<code>`, a bench budget holds it at
   * 0), and its outcome reads as refused (`refusalOf`). Returns those to write again.
   */
  sweepOwnWrites_(domain: string, throughMs?: number): { readonly domain: string; readonly id: string; readonly entry: LogEntry }[] {
    const ids = this.ownUndecided_.get(domain)
    const decided = this.#parts.decisions.byDomain_.get(domain)?.decisions
    if (ids === undefined) return []
    const again: { domain: string; id: string; entry: LogEntry }[] = []
    let guest: boolean | null = null
    for (const id of ids) {
      const at = this.againAt_(domain, id, throughMs), decision = decided?.get(id)
      if (at === 0) again.push({ domain, id, entry: this.#parts.entries.known.get(domain)!.get(id)! })
      if (at !== null || decision === undefined) continue
      // An earlier one of another guest may still take its place within the limits
      if (decision === 'accepted' && this.#parts.status.factStatus(domain, id) !== 'final' && (guest ??= this.#parts.guests.guestAllowance(domain) !== null)) continue
      ids.delete(id)
      if (decision === 'accepted') this.#parts.times.easeMargin_(domain)
      if (decision === 'refused' && this.revisedWrite(id) === undefined) {
        perfCount(`session.ownWrite.refused:${this.refusalOf(id)?.code ?? 'refused'}`)
      }
    }
    if (ids.size === 0) this.ownUndecided_.delete(domain)
    return again
  }

  /**
   * How often the voters left out this device's write `factId`, counting all its entries with that command id, and which of them did so every time. It is written
   * again each time (`writeLateAgain`). One that was only slow gets in soon. Voters who are enough to decide can keep it out for good, and
   * then its writer has to know who they are: nobody else will tell them.
   */
  leftOut(name: string, factId: string): { readonly times: number; readonly by: readonly PrincipalId[] } {
    const domain = this.#parts.domains.domainOf(name)
    const command = this.#parts.entries.known.get(domain)?.get(factId)?.request?.id, book = this.#parts.votes.held_(domain)
    let times = 0, by: PrincipalId[] = []
    if (command === undefined || book === undefined) return { times, by }
    for (const { factId: id, t } of this.#ownEntriesOf(command, domain)) {
      if (this.#parts.decisions.byDomain_.get(domain)?.decisions.get(id) !== 'refused') continue
      const copies = this.copiesOf_(domain, [id]), without = book.voters().filter(voter => copies.some(copy => book.vote(voter, copy, t) === 'veto')) as PrincipalId[]
      by = times++ === 0 ? without : by.filter(voter => without.includes(voter))
    }
    return { times, by: by.sort() }
  }

  /**
   * The write that stands for this device's write `factId` now: one refused as late is written again as a new entry with
   * the same command id; the newest one, or undefined when it was not.
   */
  revisedWrite(factId: string): string | undefined {
    let domain: string | undefined, command: string | undefined, t = Number.NEGATIVE_INFINITY
    const refused = this.refusedWrites_.get(factId)
    if (refused !== undefined) { domain = refused.domain; command = refused.commandId }
    for (const [d, facts] of this.#parts.entries.known) {
      const f = facts.get(factId)
      if (f !== undefined) { domain = d; command = f.request?.id; t = f.head.at! }
    }
    if (domain === undefined || command === undefined) return undefined
    let newest: { readonly factId: string; readonly t: number } | undefined
    for (const f of this.#ownEntriesOf(command, domain)) if (f.factId !== factId && f.t > t && (newest === undefined || f.t > newest.t)) newest = f
    return newest?.factId
  }
}

/** What `LogSession` hands on to `SessionOwnWrites`. */
export type SessionOwnWritesCalls = Pick<SessionOwnWrites, 'ownEntryFor' | 'takenBack' | 'refusalOf' | 'rewritesDue' | 'settleOwnWrites' | 'settlesOwnWrites' | 'settlingOwnWrites' | 'ownWritesDueAt' | 'settlingOnly' | 'waitsFor' | 'waitingCount' | 'withdrawal' | 'leftOut' | 'revisedWrite' | 'hasOwnUndecided'>
