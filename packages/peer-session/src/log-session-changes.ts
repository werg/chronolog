import { principalOf, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { epochKeyCommitment } from '@chronolog/crypto'
import type { LogEntry } from '@chronolog/kernel'
import { contentResourceHashes } from '@chronolog/records'
import { applyAuthorityEntry, assertionOf, type AuthoredEntry, createAuthorityEntry } from './authority-fold.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { isProposable } from './authority-values.js'
import { entryRow, type KeptEntry, signerKeys } from './entry-log.js'
import type { Approver } from './log-approver.js'
import { contentOf } from './log-programs.js'
import { assertNamedStored } from './log-result-nodes.js'
import type { SessionAsks } from './log-session-asks.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { BindTopicParams, SessionBinds } from './log-session-binds.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { SessionHost } from './log-session-host.js'
import type { GroupLockbox, LogPrincipalIdentity } from './log-session-identity.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionKeyring } from './log-session-keyring.js'
import { contentProbe } from './log-session-later.js'
import type { SessionLaws } from './log-session-laws.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import { syncFromStore } from './log-session-persistence.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { SessionReads } from './log-session-reads.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionSending } from './log-session-sending.js'
import type { SessionStanding } from './log-session-standing.js'
import type { SessionStatus } from './log-session-status.js'
import type { SessionTimes } from './log-session-times.js'
import type { AuthorityFactResult, AuthorityRefusal, BatchBindRefused, EntryReceipt, GivenEntry, LateChange, OwnChange, ShownWithKeys, StartingEpochKey, StoredLogEntry, SubmitEntryResult } from './log-session-types.js'
import { checkEntrySize, errorMessage, isRefusal, lockboxChunks, LOG_BATCH_BYTES } from './log-session-wire-limits.js'

/** Whether what an entry names is neither here nor at the service: a mistake of who made it, and no wait helps. */
const namesNothing = (err: unknown): boolean => /^CONTENT_(?:MISSING|NOT_PUBLIC|UNAVAILABLE|INVALID)\b/u.test(errorMessage(err))

/** How long the links wait for a change that a service is being asked about. Longer, and those who sign may have closed its date by then where others write. */
const LINKS_WAIT_MS = 1_000

/** A change made here that this device has nothing more to do with. */
const doneWith = ({ mine: _, unsent: __, ...kept }: KeptEntry): KeptEntry => kept

const receiptOf = ({ id, copy, at }: StoredLogEntry): EntryReceipt => ({ id, copy, at })

export interface SubmitAuthorityOptions {
  readonly lockboxes?: readonly GroupLockbox[]
  /** Author it at this time instead of now (an admission that must hold from a time on); behind a closed window it is refused as late. */
  readonly authorTimeMs?: number
  readonly epochKeys?: readonly StartingEpochKey[]
  /** What it shows of a log this one goes by (docs/SHOWN.md §1). */
  readonly shown?: ShownWithKeys
  /** The change made here that this one says again, since it came too late (`LogSession.lateChanges`). */
  readonly insteadOf?: string
  /** Others whose keys this device holds and who sign it, too: a keyring it lets in. */
  readonly along?: readonly LogPrincipalIdentity[]
  /** Who is asked about it and signs it, where the log lets it change only so (docs/APPROVALS.md). */
  readonly approved?: Approver
}

export const withApproval = ({ approved }: Pick<BindTopicParams, 'approved'>): SubmitAuthorityOptions | undefined => (approved === undefined ? undefined : { approved })

/** `res`, with what to propose for the same change where a rule asks for the agreement of others (the epochs of keys follow once it applies). */
const orProposed = (res: AuthorityFactResult, asked: readonly AuthorityAssertion[]): AuthorityFactResult => (!res.ok && res.code === 'AUTHORITY_RULE_ASKS' ? { ...res, assertions: asked.filter(isProposable) } : res)

/** What `SessionChanges` uses of the session. */
export interface SessionChangesParts extends Pick<SessionBase, 'claimed' | 'entries' | 'genesis' | 'identity' | 'keyOf' | 'keys' | 'logId' | 'modulePrograms' | 'now' | 'store'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'hostNow_' | 'online'>
  readonly standing: Pick<SessionStanding, 'begins_' | 'refreshAuthority_' | 'toldOutside_'>
  readonly publishing: Pick<SessionPublishing, 'publishContent'>
  readonly reads: Pick<SessionReads, 'getEngine'>
  readonly laws: Pick<SessionLaws, 'readyFor_' | 'shownCheck_'>
  readonly binds: Pick<SessionBinds, 'batchProblem_'>
  readonly keyring: Pick<SessionKeyring, 'keysAskedThere_' | 'setGroupKey' | 'storeLockboxChunk_'>
  readonly authority: Pick<SessionAuthority, 'authority' | 'authorityCursor_' | 'ensureAuthorityView_' | 'pullAfterAuthorityWrite_' | 'pullAuthority_' | 'trackAuthorityWrite_' | 'view_'>
  readonly judging: Pick<SessionJudging, 'maxFutureSkew_' | 'takeEntries_'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_' | 'finalityBindings_'>
  readonly status: Pick<SessionStatus, 'factStatus'>
  readonly asks: Pick<SessionAsks, 'askClosing'>
  readonly own: Pick<SessionOwnWrites, 'aged_'>
  readonly times: Pick<SessionTimes, 'assertAfterGenesis_' | 'authorNow_'>
  readonly refolding: Pick<SessionRefolding, 'refold_'>
  readonly peers: Pick<SessionPeerAccess, 'emitPeerFacts_'>
  readonly sending: Pick<SessionSending, 'submitEntries_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'specOf_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'closed' | 'notifyChange_' | 'persistenceAccess_'>
}

/** Changes of the authority made on this device, until a host has them and everybody counts them. */
export class SessionChanges {
  readonly #parts: SessionChangesParts

  constructor(parts: SessionChangesParts) {
    this.#parts = parts
  }

  async #approvedChange(approver: Approver, assertions: readonly AuthorityAssertion[]): Promise<AuthoredEntry> {
    const { creator } = this.#parts.genesis, { createApprovedAuthorityEntry, withDevice } = await import(/*! @chronolog-lazy */ './session-approvals.js')
    return createApprovedAuthorityEntry({ logId: this.#parts.logId, creator, approver: withDevice(approver, this.#parts.authority.authority?.latest().registers, this.#parts.identity), now: () => this.#parts.times.authorNow_(AUTHORITY_DOMAIN), assertions })
  }

  /** Throws where `assertions` name content by its own hash that this device knows as private alone. Anybody may read them. */
  #refusePrivateNames(assertions: readonly AuthorityAssertion[]): Promise<void> | undefined {
    const names = contentResourceHashes([assertions])
    // Nobody waits where nothing is named
    return names.length === 0 ? undefined : this.#refusePrivateIn(names)
  }

  async #refusePrivateIn(names: readonly string[]): Promise<void> {
    const hash = await (await contentProbe()).privateBelow(this.#parts.claimed, names, true)
    if (hash !== undefined) {
      throw Object.assign(new Error(`CONTENT_PRIVATE:${hash}: this device knows it as private content alone, and anybody may read the authority. \`bindTopic\` binds a program of a private domain by the name of its sealed copy`), { code: 'CONTENT_PRIVATE' })
    }
  }

  /** Settle authority assertions signed by another principal: one whose keys this device holds (a keyring publishing its wrap key), or an approver. */
  async submitAuthorityAs(author: LogPrincipalIdentity | Approver, assertions: readonly AuthorityAssertion[]): Promise<AuthorityFactResult> {
    this.#parts.life.assertOpen_()
    const names = this.#refusePrivateNames(assertions)
    if (names !== undefined) await names
    return orProposed(await this.change_('ask' in author ? await this.#approvedChange(author, assertions) : createAuthorityEntry({ logId: this.#parts.logId, author, authorTimeMs: this.#parts.times.authorNow_(AUTHORITY_DOMAIN), assertions })), assertions)
  }

  /**
   * Settle authority assertions signed by this session's identity, then fold them in. `epochKeys`
   * are the keys of the epochs its `group_epoch` assertions start: each is held from the fold that
   * first shows its epoch (no reader sees this device's own epoch without its key), and never when the entry is refused.
   */
  async submitAuthority(assertions: readonly AuthorityAssertion[], options?: SubmitAuthorityOptions): Promise<AuthorityFactResult | BatchBindRefused> {
    this.#parts.life.assertOpen_()
    const names = this.#refusePrivateNames(assertions)
    if (names !== undefined) await names
    // A batch program is tried before it is bound, whatever else the fact says (`bindTopic`)
    for (const a of assertions) {
      // The rules don't see what a command made in a branch, so whoever begins a domain looks there first (docs/TOPIC_TREE.md)
      if (a.relation === 'settings' && this.#parts.authority.view_?.latest().registers.settings.has(a.topic) !== true) {
        const taken = [...this.#parts.reads.getEngine(a.topic).topics].filter(t => `${t}/`.startsWith(`${a.topic}/`)).sort()
        if (taken.length > 0) return { ok: false, code: 'DOMAIN_NAME_TAKEN', reason: `${a.topic} can't begin a domain: there is ${taken.slice(0, 5).join(', ')}${taken.length > 5 ? ', …' : ''}` }
      }
      if (a.relation !== 'bind' && a.relation !== 'rebind') continue
      const bound = this.#parts.authority.view_?.latest().registers.bindingsOf(a.topics)[0]
      if (a.relation === 'rebind' && bound === undefined) continue
      const problem = await this.#parts.binds.batchProblem_(a, this.#parts.domains.domainOf(a.topics[0]!), a.relation === 'bind' ? undefined : bound)
      if (problem !== null) return problem
    }
    return this.submit_(assertions, options)
  }

  async submit_(asked: readonly AuthorityAssertion[], options?: SubmitAuthorityOptions): Promise<AuthorityFactResult> {
    // Both can't be in the authority: an invitation is given once, say
    const old = options?.insteadOf === undefined ? undefined : this.#parts.entries.row(AUTHORITY_DOMAIN, options.insteadOf)
    if (this.#isOnlyHere(old)) this.#parts.authority.view_!.forget(old!.id)
    // Who had left a group is what this device knows now, without what it says again
    const groups = this.#parts.authority.view_?.latest().registers.groups, assertions = asked.map((a): AuthorityAssertion => {
      const left = a.relation === 'group_epoch' ? groups?.get(a.group)?.left ?? '' : ''
      return left === '' ? a : { ...a, left } as AuthorityAssertion
    })
    if (options?.authorTimeMs !== undefined) this.#parts.times.assertAfterGenesis_(options.authorTimeMs)
    const starting = (options?.epochKeys ?? []).map(k => {
      const epoch = epochKeyCommitment(k.key)
      if (!assertions.some(a => a.relation === 'group_epoch' && a.group === k.group && a.epoch === epoch)) throw new Error(`SESSION_EPOCH_KEY_UNASSERTED:${k.group}`)
      return { epoch, start: { group: k.group, key: Uint8Array.from(k.key), ...(k.pseudonymSeed !== undefined ? { pseudonymSeed: Uint8Array.from(k.pseudonymSeed) } : {}) } }
    })
    const made = options?.approved !== undefined ? await this.#approvedChange(options.approved, assertions)
      : createAuthorityEntry({ logId: this.#parts.logId, author: this.#parts.identity, authorTimeMs: options?.authorTimeMs ?? this.#parts.times.authorNow_(AUTHORITY_DOMAIN), assertions, ...(options?.shown === undefined ? {} : { shown: options.shown }), ...(options?.along === undefined ? {} : { along: options.along }) })
    // Waiting from before the entry can fold
    for (const s of starting) this.#startingKeys.set(s.epoch, s.start)
    const res = await this.change_(made, options)
    for (const s of starting) this.#startingKeys.delete(s.epoch)
    // Another log that goes by this one hears of it once it is final (`signRights`)
    if (res.ok && (this.#parts.authority.view_?.latest().registers.askedMs ?? 0) > 0) this.#parts.asks.askClosing(AUTHORITY_DOMAIN, res.factId)
    return orProposed(res, asked)
  }

  /** Keys of epochs this device is starting (`submitAuthority`'s `epochKeys`) not folded yet, by epoch. */
  readonly #startingKeys = new Map<string, StartingEpochKey>()

  /**
   * Hold the key of each epoch this device is starting that the authority now shows. The key of an epoch that left the fold (its entry came
   * too late) stays: it opens what was sealed under it, and nothing is sealed under it any more (`getGroupKey`). Runs in the
   * same synchronous step as each change of the authority's fold (on open too: a restore folds the
   * stored authority after loading the stored keys), so no reader ever sees this device's own epoch
   * without its key.
   */
  settleStartedKeys_(): void {
    const groups = this.#parts.authority.view_?.latest().registers.groups
    if (groups === undefined) return
    for (const [epoch, s] of this.#startingKeys) {
      if (groups.get(s.group)?.epochs.has(epoch) !== true) continue
      this.#startingKeys.delete(epoch)
      this.#parts.keyring.setGroupKey(s.group, s.key, s.pseudonymSeed)
    }
  }

  /**
   * A change of the authority, by this device or another key it holds: an entry like any other. It is checked here by the
   * rules of the log, kept, and in this device's state from then on. A service that can be reached is asked at once, and the links
   * get it when that has answered, so that one it refuses leaves no trace. Where none answers, the links have it at once and
   * the service gets it later (`sendChanges`). `ownChanges` says how it stands until it is in force for everybody.
   */
  async change_(made: AuthoredEntry, { lockboxes = [], authorTimeMs, insteadOf }: SubmitAuthorityOptions = {}): Promise<AuthorityFactResult> {
    checkEntrySize(made.entry)
    if (this.#parts.modulePrograms !== null) await assertNamedStored(this.#parts.modulePrograms.options.cas, made.said)
    if (this.#parts.standing.toldOutside_ !== null) return this.#changeFromOutside(made, lockboxes)
    return this.#parts.authority.trackAuthorityWrite_((async () => {
      const { said } = made, { id } = said, asks = this.#asksHost, { row } = entryRow(this.#parts.logId, this.#parts.domains.specOf_(AUTHORITY_DOMAIN)!, made.entry)
      const old = insteadOf === undefined ? undefined : this.#parts.entries.row(AUTHORITY_DOMAIN, insteadOf), before = old && { row: old, entry: this.#parts.entries.entry(AUTHORITY_DOMAIN, old.copy)! }
      // What it shows of another log is checked with the keys of those who signed there
      for (const [, key] of made.keys) this.#parts.keys.pass(key)
      let refused = await this.#rulesRefuse(said)
      // It may rest on what somebody else has said meanwhile
      if (refused !== null && asks && await this.#parts.standing.refreshAuthority_().catch(() => false)) refused = await this.#rulesRefuse(said)
      if (refused !== null) return refused
      const kept: KeptEntry = { ...row, unsent: true, mine: { ...lockboxes.length > 0 ? { boxes: lockboxes } : {}, ...authorTimeMs !== undefined ? { dated: true as const } : {} } }
      if (before !== undefined && this.#parts.store !== null && !await this.#parts.store.noteMade(before, made => made.mine === undefined ? null : doneWith(made), { row: kept, entry: said })) {
        // A sibling tab has said it again
        this.#parts.entries.forget(AUTHORITY_DOMAIN, [id])
        await syncFromStore(this.#parts.life.persistenceAccess_)
        return { ok: true, entry: receiptOf(row), factId: id, sent: false }
      }
      if (asks) this.asking_.add(id)
      // Whom it lets in has signed nothing here yet, so nobody has a key of theirs to give
      for (const says of said.says) { const a = assertionOf(says); if (a?.relation === 'admit') this.#parts.keyring.keysAskedThere_.add(principalOf(a.key)) }
      try {
        // Once it is kept it is made. A program that isn't here and can't be fetched now keeps its domain waiting, not this change
        const fold = async (work: Promise<unknown>): Promise<void> => { try { await work } catch (err) { if (this.#parts.life.closed || this.#parts.entries.row(AUTHORITY_DOMAIN, id) === undefined) throw err } }
        await fold(this.#parts.judging.takeEntries_(AUTHORITY_DOMAIN, [{ entry: made.entry, unsent: true, mine: kept.mine! }], 'author', { keys: made.keys }))
        if (before !== undefined) this.#replaced(before.row, id)
        await fold(this.#parts.refolding.refold_([AUTHORITY_DOMAIN]))
        if (!asks) return { ok: true, entry: receiptOf(row), factId: id, sent: false }
        // An answer that takes long is waited for, but the links get it meanwhile
        const letOut = setTimeout(() => this.#letOut(id), LINKS_WAIT_MS)
        let answer: SubmitEntryResult | null
        try { answer = await this.#handInChange(this.#parts.entries.row(AUTHORITY_DOMAIN, id)!) } catch (err) {
          if (this.#parts.life.closed) throw err
          if (namesNothing(err) && before === undefined && this.#isOnlyHere(this.#parts.entries.row(AUTHORITY_DOMAIN, id))) { await this.#takeBack(id); throw err }
          answer = null
          this.#parts.host.at_.answers = false
        } finally { clearTimeout(letOut) }
        if (answer?.ok === false && this.#isOnlyHere(this.#parts.entries.row(AUTHORITY_DOMAIN, id))) {
          if (before === undefined) { await this.#takeBack(id); return answer as AuthorityRefusal }
          // Nobody is there to hear of it now, as somebody was who changed something: the person finds it by `ownChanges`
          const why = await this.#rulesRefuse(said)
          if (why !== null) await this.refuseChange(id, why)
        }
        return { ok: true, entry: receiptOf(row), factId: id, sent: answer?.ok === true, ...(answer?.ok === true && answer.deduplicated === true ? { deduplicated: true } : {}) }
      } finally { this.#letOut(id) }
    })())
  }

  /**
   * What a device says that doesn't read the log, as itself or by a key it holds (a keyring that lets it in): it has too little of the
   * authority to judge it, so nothing is kept here and a service that has the log answers.
   */
  async #changeFromOutside(made: AuthoredEntry, lockboxes: readonly GroupLockbox[]): Promise<AuthorityFactResult> {
    if (this.#parts.host.host === null || !this.#parts.host.online) throw new Error('SESSION_NO_HOST')
    const [answer] = await this.#parts.sending.submitEntries_(AUTHORITY_DOMAIN, [{ entry: made.entry, keys: made.keys, ...(lockboxes.length > 0 ? { lockboxes } : {}) }])
    if (answer === undefined) return { ok: false, code: 'ENTRY_INVALID', reason: 'the service gave no answer for it' }
    if (!answer.ok) return answer as AuthorityRefusal
    await this.#parts.standing.refreshAuthority_()
    return { ok: true, entry: answer.entry, factId: made.said.id, sent: true }
  }

  /** Whether a service is asked about a change made here before anybody hears of it. Where none has the log yet (`begins`), nobody can object. */
  get #asksHost(): boolean { return this.#parts.host.host !== null && this.#parts.host.online && this.#parts.standing.begins_ === null }

  /** Changes made here that the service is being asked about for the first time: nobody else hears of them until it answers. */
  readonly asking_ = new Set<string>()
  #letOut(id: string): void {
    if (this.asking_.delete(id) && this.#parts.entries.row(AUTHORITY_DOMAIN, id) !== undefined) this.#parts.peers.emitPeerFacts_({ domain: AUTHORITY_DOMAIN, copies: [id], source: 'author' })
  }

  /** Whether nobody but this device has a change made here. */
  #isOnlyHere(row: KeptEntry | undefined): boolean { return row?.mine !== undefined && row.unsent === true && row.mine.given !== true && row.mine.sending !== true }

  /** Why the rules of the log don't take a change where its date puts it, by the authority held here; null: they do, or that can't be told here. */
  async #rulesRefuse(said: LogEntry): Promise<AuthorityRefusal | null> {
    const genesis = this.#parts.genesis, view = this.#parts.authority.ensureAuthorityView_(), at = said.head.at!, t = view.positionOf(said)
    if (at > this.#parts.host.hostNow_() + this.#parts.judging.maxFutureSkew_(AUTHORITY_DOMAIN)) {
      const retryAtMs = at - this.#parts.judging.maxFutureSkew_(AUTHORITY_DOMAIN)
      return { ok: false, code: 'FACT_FROM_FUTURE', retryAtMs, reason: `FACT_FROM_FUTURE: retry at ${retryAtMs}` }
    }
    if (at < genesis.createdAtMs) return { ok: false, code: 'BEFORE_GENESIS', reason: `BEFORE_GENESIS: authored at ${at}, before the log was created at ${genesis.createdAtMs}` }
    if (t - 1 < view.startsAtMs) return null
    const before = view.atTime(t - 1)
    await this.#parts.laws.readyFor_([said], before.registers)
    const applied = applyAuthorityEntry(authorityGenesisOf(genesis), before.registers, said, t, this.#parts.laws.shownCheck_ ?? undefined)
    if (applied.ok) return null
    const { code, reason, rules, together, lacks } = applied
    return { ok: false, code, reason, ...(lacks === undefined ? {} : { lacks }), ...(rules === undefined ? {} : { rules }), ...(together === undefined ? {} : { together }) }
  }

  /** The changes on their way to the service, whoever sends them. A service that is slow to answer is asked once. */
  readonly underway_ = new Map<string, Promise<SubmitEntryResult>>()

  /** Give the service a change made here: the content it names, then the entry with its lockboxes. What the log has past this device's comes back with the answer. */
  #handInChange(row: KeptEntry): Promise<SubmitEntryResult> {
    const work = this.#giveChange(row).finally(() => { this.underway_.delete(row.id) })
    this.underway_.set(row.id, work)
    return work
  }

  async #giveChange(row: KeptEntry): Promise<SubmitEntryResult> {
    const content = contentOf(row), given: GivenEntry = { entry: row.entry!, keys: signerKeys([row.entry!], this.#parts.keyOf) }
    if (content.length > 0) await this.contentAhead_(content)
    await this.hearFirst_()
    // A request stays within LOG_BATCH_BYTES: the entry takes the lockboxes that fit, the rest follow it
    const [first = [], ...rest] = lockboxChunks(row.mine?.boxes ?? [], LOG_BATCH_BYTES - row.entry!.length), after = this.#parts.authority.authorityCursor_()
    const unsend = await this.noteSending_([row])
    if (unsend === null) return { ok: false, code: 'ENTRY_INVALID', reason: 'it was taken back' }
    const [answer] = await this.#parts.sending.submitEntries_(AUTHORITY_DOMAIN, [{ ...given, ...(first.length > 0 ? { lockboxes: first } : {}) }], { after })
    if (answer?.ok === false) unsend()
    if (answer === undefined || !answer.ok) return answer ?? { ok: false, code: 'ENTRY_INVALID', reason: 'the service gave no answer for it' }
    if (answer.deduplicated === true) await this.#takeBack(row.id)
    else this.noteGiven_(row)
    // Whoever the change puts out (a keyring that put another in its own place) is taken, and reads and stores no more: what didn't fit follows from
    // whoever else holds it
    try {
      for (const chunk of rest) await this.#parts.keyring.storeLockboxChunk_(chunk)
      if (rest.length === 0) await this.#parts.authority.pullAfterAuthorityWrite_(after, answer)
      else await this.#parts.authority.pullAuthority_()
    } catch (err) { if (!/REQUEST_UNAUTHORIZED:read$/u.test(errorMessage(err))) throw err }
    this.settleChanges_()
    this.tellSent_(row.id, true)
    return answer
  }

  /** Where the service did not answer last, a request that says nothing about what waits goes first: while it fails, all of that can be taken back. */
  async hearFirst_(): Promise<void> {
    if (this.#parts.host.at_.answers) return
    await this.#parts.standing.refreshAuthority_()
    this.#parts.host.at_.answers = true
  }

  /**
   * Changes made here are about to be given to the service: note that durably first, so that none of them is taken back where the answer is lost.
   * Answers what to call where the service refuses them, or null where one of them was taken back or said again meanwhile, and then none goes.
   */
  async noteSending_(rows: readonly KeptEntry[]): Promise<(() => void) | null> {
    // A mark from an earlier request, whose answer was lost, is not this one's to take off
    const marked: string[] = [], mark = (kept: KeptEntry): KeptEntry | null => kept.mine === undefined ? null : { ...kept, mine: { ...kept.mine, sending: true } }
    const unsend = (): void => {
      for (const copy of marked) this.#parts.entries.note(AUTHORITY_DOMAIN, copy, ({ mine, ...kept }) => { const { sending: _, ...left } = mine ?? {}; return { ...kept, ...(mine === undefined ? {} : { mine: left }) } })
    }
    for (const { copy } of rows) {
      const row = this.#parts.entries.row(AUTHORITY_DOMAIN, copy), entry = this.#parts.entries.entry(AUTHORITY_DOMAIN, copy)
      if (row?.mine === undefined || row.mine.sending === true || entry === undefined) continue
      if (this.#parts.store !== null && !await this.#parts.store.noteMade({ row, entry }, mark)) break
      this.#parts.entries.note(AUTHORITY_DOMAIN, copy, kept => mark(kept) ?? kept)
      marked.push(copy)
    }
    if (rows.every(({ copy }) => this.#parts.entries.row(AUTHORITY_DOMAIN, copy)?.mine?.sending === true)) return unsend
    unsend()
    return null
  }

  /** What a change names goes to a service before it. Where none answers it goes later, with the change; what this device lacks itself is its caller's mistake. */
  async contentAhead_(hashes: readonly string[]): Promise<void> {
    if (!this.#asksHost) return
    try { await this.#parts.publishing.publishContent(hashes) } catch (err) { if (this.#parts.life.closed || /^(?:CONTENT|SESSION)_/u.test(errorMessage(err))) throw err }
  }

  changesToSend_(): KeptEntry[] {
    return this.#parts.entries.mine(AUTHORITY_DOMAIN).filter(row => row.unsent === true && row.mine!.refused === undefined && !this.asking_.has(row.id))
  }

  /** What says a late change again, with new keys (`LogApplicationSession`). Without it a late one goes out as it is. */
  renewChanges: (() => Promise<void>) | null = null

  /**
   * Hand in the changes made here that no service has, the oldest first and before any write, which may rest on them. One that may
   * be too late by now is judged by what the votes say since, and said again rather than sent. Returns those the service refused.
   */
  async sendChanges_(): Promise<{ factId: string; code: string; reason?: string }[]> {
    const rejected: { factId: string; code: string; reason?: string }[] = []
    if (this.#parts.host.host === null || !this.#parts.host.online || this.changesToSend_().length === 0) return rejected
    if (this.changesToSend_().some(row => this.isPast_(row))) {
      if (!await this.#parts.standing.refreshAuthority_()) return rejected
      await this.renewChanges?.()
    }
    for (const row of this.changesToSend_()) {
      if (this.renewChanges !== null && this.isLate_(row)) continue
      // Who made it hears the answer. Without one it is sent again here
      const underway = this.underway_.get(row.id)
      if (underway !== undefined && await underway.then(() => true, () => false)) continue
      let answer: SubmitEntryResult
      try { answer = await this.#handInChange(row) } catch (err) {
        // A refusal of what this change names says nothing about the others: it waits, and they and the pull go on
        const reason = errorMessage(err), [code] = reason.split(':', 1) as [string]
        if (!isRefusal(err) || !code.startsWith('CONTENT_')) throw err
        if (namesNothing(err)) await this.refuseChange(row.id, { code, reason })
        rejected.push({ factId: row.id, code, reason })
        continue
      }
      const said = this.#parts.entries.entry(AUTHORITY_DOMAIN, row.copy)
      // Taken back meanwhile: there is nothing to hear of it
      if (answer.ok || said === undefined) continue
      const refused = await this.#rulesRefuse(said)
      // What only holds at this service may pass, and says nothing about the change
      if (refused !== null) await this.refuseChange(row.id, refused)
      rejected.push({ factId: row.id, code: answer.code, ...('reason' in answer ? { reason: answer.reason } : {}) })
    }
    return rejected
  }

  /** The service has a change made here, with its lockboxes. */
  noteGiven_(row: KeptEntry): void {
    this.#parts.entries.note(AUTHORITY_DOMAIN, row.copy, ({ unsent: _, mine, ...kept }) => {
      const { boxes: __, ...left } = mine ?? {}
      return { ...kept, ...(mine === undefined ? {} : { mine: { ...left, given: true } }) }
    })
  }

  /** Whether the time a change was made at may be closed for those who sign the authority. */
  isPast_(row: KeptEntry): boolean {
    return this.#parts.own.aged_(AUTHORITY_DOMAIN, row.at, this.#parts.now())
  }

  /** Whether a change made here came too late: they closed its time without it. */
  isLate_(row: KeptEntry): boolean {
    if (row.mine === undefined || row.mine.refused !== undefined) return false
    return this.#parts.decisions.byDomain_.get(AUTHORITY_DOMAIN)?.decisions.get(row.id) === 'refused'
  }

  /** The changes made here that aren't in force for everybody yet, or never will be, the oldest first. */
  ownChanges(): readonly OwnChange[] {
    return this.#parts.entries.mine(AUTHORITY_DOMAIN).flatMap(row => {
      const entry = this.#parts.entries.entry(AUTHORITY_DOMAIN, row.copy), refusal = row.mine!.refused
      if (entry === undefined || (refusal === undefined && this.#parts.status.factStatus(AUTHORITY_DOMAIN, row.id) === 'final')) return []
      const state = refusal !== undefined ? 'refused' : this.isLate_(row) ? 'late' : row.unsent === true ? 'here' : 'sent'
      return [{ id: row.id, atMs: row.at, says: entry.says.flatMap(s => assertionOf(s) ?? []), state, ...(refusal !== undefined ? { refusal } : {}) } satisfies OwnChange]
    })
  }

  /** The changes made here that came too late, each with what is to be said again (`submitAuthority`'s `insteadOf`): what the log would still go by today, had it had it in time. */
  lateChanges(): readonly LateChange[] {
    const view = this.#parts.authority.view_
    return view === null ? [] : this.#parts.entries.mine(AUTHORITY_DOMAIN).filter(row => this.isLate_(row)).flatMap(row => {
      const entry = this.#parts.entries.entry(AUTHORITY_DOMAIN, row.copy)
      if (entry === undefined) return []
      const late = { code: 'late', reason: 'it came after those who sign had closed its time' }
      if (entry.by !== this.#parts.identity.id || row.mine!.dated === true) return [{ id: row.id, says: [], groups: [], moot: late }]
      const isKey = (a: AuthorityAssertion): boolean => a.relation === 'group_epoch' || a.relation === 'group_pseudonyms'
      const all = entry.says.flatMap(s => assertionOf(s) ?? []), says = view.stillSaid(entry).flatMap(s => assertionOf(s) ?? []).filter(a => !isKey(a))
      // Keys alone are started again by whoever finds that they are due
      const gone = entry.says.filter(s => { const a = assertionOf(s); return a !== null && a !== undefined && !isKey(a) })
      const superseded = says.length === 0 && gone.some(one => view.wouldChange({ ...entry, says: [one] }, this.#parts.host.hostNow_()))
      // Where somebody else has started one since, it is not this one's turn any more
      const newest = view.latest().registers.groups, groups = [...new Set(all.flatMap(a => a.relation === 'group_epoch' && (says.length > 0 || (newest.get(a.group)?.startedMs ?? 0) <= row.at) ? [a.group] : []))]
      return [{ id: row.id, says, groups, ...(entry.shown.length > 0 ? { shown: { rows: entry.shown, keys: signerKeys([row.entry!], this.#parts.keyOf) } } : {}), ...(superseded ? { moot: { code: 'superseded', reason: 'it came late, and somebody has said something else since' } } : {}) }]
    })
  }

  /** A change made here has no effect and isn't said again. Its person hears why (`ownChanges`), if there is a reason to. */
  async refuseChange(id: string, refusal?: { readonly code: string; readonly reason?: string }): Promise<void> {
    const row = this.#parts.entries.row(AUTHORITY_DOMAIN, id)
    if (row?.mine === undefined) return
    if (refusal === undefined) { if (this.#isOnlyHere(row)) await this.#takeBack(id); else this.#parts.entries.note(AUTHORITY_DOMAIN, row.copy, doneWith) } else {
      const onlyHere = this.#isOnlyHere(row), { code, reason } = refusal
      this.#parts.entries.note(AUTHORITY_DOMAIN, row.copy, ({ unsent: _, ...kept }) => ({ ...kept, mine: { ...(onlyHere ? {} : { given: true as const }), refused: { code, ...(reason !== undefined ? { reason } : {}) } } }))
      if (onlyHere) { this.#parts.authority.view_!.forget(id); await this.#parts.refolding.refold_([AUTHORITY_DOMAIN]) }
    }
    this.tellSent_(id, false)
    this.#parts.life.notifyChange_([AUTHORITY_DOMAIN])
  }

  /** The person has seen that a change of theirs was refused (`ownChanges`). */
  async dismissChange(id: string): Promise<void> {
    this.#parts.life.assertOpen_()
    const row = this.#parts.entries.row(AUTHORITY_DOMAIN, id)
    if (row?.mine?.refused === undefined) return
    if (row.mine.given === true) this.#parts.entries.note(AUTHORITY_DOMAIN, row.copy, doneWith)
    else this.#parts.entries.forget(AUTHORITY_DOMAIN, [row.copy])
    this.#parts.life.notifyChange_([AUTHORITY_DOMAIN])
  }

  /** Take back a change made here that nobody else has. False: somebody may have it. */
  async takeBackChange(id: string): Promise<boolean> {
    const now = this.#saidAgainAs(id)
    if (this.asking_.has(now) || !this.#isOnlyHere(this.#parts.entries.row(AUTHORITY_DOMAIN, now))) return false
    await this.#takeBack(now)
    this.tellSent_(now, false)
    return true
  }

  async #takeBack(id: string): Promise<void> {
    this.#parts.entries.forget(AUTHORITY_DOMAIN, [id])
    this.#parts.authority.view_?.forget(id)
    this.settleStartedKeys_()
    await this.#parts.refolding.refold_([AUTHORITY_DOMAIN])
  }

  /** What was said again, by the id it had. */
  readonly #saidAgain = new Map<string, string>()
  #saidAgainAs(id: string): string { let now = id; for (let next; (next = this.#saidAgain.get(now)) !== undefined;) now = next; return now }

  #replaced(old: KeptEntry, by: string): void {
    this.#saidAgain.set(old.id, by)
    if (this.#isOnlyHere(old)) this.#parts.entries.forget(AUTHORITY_DOMAIN, [old.copy])
    else this.#parts.entries.note(AUTHORITY_DOMAIN, old.copy, doneWith)
  }

  readonly #sentWaiters = new Set<(id: string, sent: boolean) => void>()
  tellSent_(id: string, sent: boolean): void { for (const waiter of [...this.#sentWaiters]) waiter(id, sent) }

  /** Resolves once a service has a change made here, whenever that is, also said again. False: it never will. */
  changeSent(id: string, signal?: AbortSignal): Promise<boolean> {
    const row = this.#parts.entries.row(AUTHORITY_DOMAIN, this.#saidAgainAs(id))
    if (row === undefined || row.mine?.refused !== undefined) return Promise.resolve(false)
    if (row.unsent !== true) return Promise.resolve(true)
    return new Promise((resolve, reject) => {
      const done = (): void => { this.#sentWaiters.delete(heard); signal?.removeEventListener('abort', stop) }
      const heard = (which: string, sent: boolean): void => { if (which === this.#saidAgainAs(id)) { done(); resolve(sent) } }
      const stop = (): void => { done(); reject(signal!.reason as Error) }
      if (signal?.aborted === true) { reject(signal.reason as Error); return }
      this.#sentWaiters.add(heard)
      signal?.addEventListener('abort', stop)
    })
  }

  /** Let go of the changes made here that are in force for everybody and that a service has. One that others kept from having any effect is named to its person. */
  settleChanges_(): void {
    const view = this.#parts.authority.view_
    if (view === null) return
    for (const row of this.#parts.entries.mine(AUTHORITY_DOMAIN)) {
      if (row.mine!.refused !== undefined || row.unsent === true) continue
      const behind = view.behindBase(row)
      if (!behind && this.#parts.decisions.finalityBindings_(AUTHORITY_DOMAIN).length > 0 && this.#parts.status.factStatus(AUTHORITY_DOMAIN, row.id) !== 'final') continue
      const said = this.#parts.entries.entry(AUTHORITY_DOMAIN, row.copy), without = said === undefined || behind ? null : view.whyWithout(said)
      this.#parts.entries.note(AUTHORITY_DOMAIN, row.copy, without === null ? doneWith : kept => ({ ...kept, mine: { given: true, refused: without } }))
    }
  }
}

/** What `LogSession` hands on to `SessionChanges`. */
export type SessionChangesCalls = Pick<SessionChanges, 'submitAuthorityAs' | 'submitAuthority' | 'renewChanges' | 'ownChanges' | 'lateChanges' | 'refuseChange' | 'dismissChange' | 'takeBackChange' | 'changeSent'>
