import type { LogSession } from './log-session.js'
import { bytesToHex, type PrincipalId, sameStep, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { Use } from '@chronolog/state-tree'
import { personOf } from './authority-members.js'
import { logOf, seatOver } from './authority-sources.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { AuthorityRegisters } from './authority-registers.js'
import { deviceSubjectOf } from './authority-values.js'
import type { EarlyAccess, RemovalStands } from './early-word.js'
import { votesDomain } from './entry-log.js'
import type { Approver } from './log-approver.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionChanges } from './log-session-changes.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { SessionHost } from './log-session-host.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPast } from './log-session-past.js'
import type { SessionRoots } from './log-session-roots.js'
import type { SessionStatus } from './log-session-status.js'
import type { SessionTimes } from './log-session-times.js'
import type { AuthorityFactResult, BootCheckpoint, ShownWithKeys } from './log-session-types.js'
import type { SessionVoting } from './log-session-voting.js'
import type { SaidWithRows, SignedAuthority } from './seats-between-logs.js'
import type { ShowRow, ShowRowsAccess, ShowRowsOptions, SignedState } from './show-rows.js'
import { type NamedRight, signRight } from './shown-rights.js'
import { rootNamed, rootsList, showRoot } from './signed-root.js'

/** What `SessionSeats` uses of the session. */
export interface SessionSeatsParts extends Pick<SessionBase, 'authorityRoots' | 'entries' | 'genesis' | 'identity' | 'keyOf' | 'keys' | 'logId' | 'now' | 'states' | 'votes'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'hostNow_'>
  readonly changes: Pick<SessionChanges, 'change_' | 'submitAuthority'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly roots: Pick<SessionRoots, 'signers_' | 'voteRoot'>
  readonly decisions: Pick<SessionDecisions, 'decide_'>
  readonly status: Pick<SessionStatus, 'finality'>
  readonly voting: Pick<SessionVoting, 'sendVotes_' | 'votesRead_'>
  readonly times: Pick<SessionTimes, 'authorNow_'>
  readonly past: Pick<SessionPast, 'past_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'whileOpen_'>
}

/** What one log shows another: signed rights and state, seats held for a log, and removals said early. */
export class SessionSeats {
  readonly #parts: SessionSeatsParts

  constructor(parts: SessionSeatsParts) {
    this.#parts = parts
  }

  /**
   * What another log, a page or Postgres is shown of this one (docs/SHOWN.md): `rows` under the root of `checkpoint`, which enough of this log's signers signed.
   * `hints`: what came beside it (`decodeCheckpointBundle`), or the base this device made it of. It goes into another log's write as `LogSubmission.shown`.
   */
  showRows(checkpoint: Pick<BootCheckpoint, 'domain' | 'votes'>, hints: SignedState, rows: readonly ShowRow[], options?: ShowRowsOptions): Promise<ShownWithKeys> {
    return this.#parts.life.whileOpen_(async () => (await import('./show-rows.js')).showRows(this.#showAccess, checkpoint, hints, rows, options))
  }

  get #showAccess(): ShowRowsAccess {
    return {
      logId: this.#parts.logId, keyOf: this.#parts.keyOf, states: this.#parts.states, genesis: this.#parts.genesis,
      registers: () => this.#parts.authority.view_?.latest().registers ?? AuthorityRegisters.initial(authorityGenesisOf(this.#parts.genesis)),
      authorityEntries: ids => this.#parts.entries.opened(AUTHORITY_DOMAIN, ids),
      treeOf: registers => this.#parts.authorityRoots.treeOf(registers),
      outcomes: async domain => (await this.#parts.past.past_()).outcomes(domain),
    }
  }

  /** The newest state of the authority that enough of the log's signers signed, where this device can make it too. */
  async #signedAuthority(): Promise<SignedAuthority | null> {
    const view = this.#parts.authority.view_, { signers: { step }, lists } = this.#parts.roots.signers_(), list = lists.get(rootsList(lists, AUTHORITY_DOMAIN))
    if (view === null || list === undefined) return null
    const signers = new Map(Object.entries(list.signers).filter(([, { since }]) => since <= step.number).map(([by, { weight, until }]) => [by, { weight, untilMs: until * 60_000 }]))
    const last = this.#parts.votes.held_(AUTHORITY_DOMAIN)?.latestRoot({ under: step, signers, enough: list.need }) ?? null
    // What this device started from has its votes in the answer that brought it
    const offered = this.#parts.host.at_.lastBoot?.bestCheckpoints[AUTHORITY_DOMAIN] ?? null, first = offered === null ? null : rootNamed(offered.votes)
    const from = first !== null && sameStep(first.under, step) && first.cut.throughMs > (last?.through ?? Number.NEGATIVE_INFINITY) ? { throughMs: first.cut.throughMs, root: first.stateRoot } : null
    const at = from ?? (last === null ? null : { throughMs: last.through, root: last.root })
    if (at === null || at.throughMs < view.startsAtMs || at.throughMs > (this.#parts.decisions.decide_(AUTHORITY_DOMAIN)?.finalThroughMs ?? Number.NEGATIVE_INFINITY)) return null
    const { registers } = view.atTime(at.throughMs)
    if (this.#parts.authorityRoots.rootOf(registers) !== at.root) return null
    const votes = offered !== null && from !== null ? offered.votes : (await this.#parts.entries.opened(votesDomain(AUTHORITY_DOMAIN), new Set(last!.votes))).map(showRoot)
    return { throughMs: at.throughMs, votes, registers }
  }

  /** What the early words of this log need of the session (`early-word.ts`). */
  get #earlyAccess(): EarlyAccess {
    return {
      logId: this.#parts.logId, identity: this.#parts.identity, view: this.#parts.authority.view_, roots: this.#parts.authorityRoots, entries: this.#parts.entries, book: this.#parts.votes.held_(AUTHORITY_DOMAIN), served: this.#parts.host.host !== null, now: () => this.#parts.now(),
      signedMs: async () => (await this.#signedAuthority())?.throughMs ?? 0,
      vote: async root => await this.#parts.votes.vote_(AUTHORITY_DOMAIN, () => ({ root })) !== null,
      passKey: key => { this.#parts.keys.pass(key) },
      refresh: async () => (await this.#parts.changes.submitAuthority([{ relation: 'refresh', people: [] }])).ok,
      sendVotes: () => this.#parts.voting.sendVotes_().catch(() => undefined),
    }
  }

  /**
   * Say at once what the authority is now, where other logs go by it and this device took somebody's right away: until enough signers
   * sign that, they put out whom this word may put out (docs/SHOWN.md §1). `proof`: one of the owner's proofs says it instead, and puts out `gone`,
   * also a device that signs. Whether it is said.
   */
  async signEarly(proof?: LogPrincipalIdentity, gone: readonly PrincipalId[] = []): Promise<boolean> {
    const registers = this.#parts.authority.view_?.latest().registers
    if (registers === undefined || registers.askedMs === 0 || !this.#parts.voting.votesRead_) return false
    // Everybody says it of what they took themselves. Mostly there is nothing, and this comes with every sync
    const lost = new Set([...registers.audiences.values()].map(a => a.lost)), took = this.#parts.entries.of(AUTHORITY_DOMAIN).filter(({ head }) => head.at !== null && lost.has(head.at) && bytesToHex(head.by) === this.#parts.identity.id)
    if (proof === undefined && took.length === 0) return false
    return (await import('./early-word.js')).signEarly(() => this.#earlyAccess, Math.max(0, ...took.map(({ head }) => head.at!)), proof && { key: proof, gone })
  }

  /**
   * The same by a passkey in the approval window, and with it what it says of who signs (`says`): one yes is for both. `gone`: whom it puts out, `by`: the passkey, among
   * those of the owner. What comes back writes each, once.
   */
  async askForRemoval(approver: Approver, gone: readonly PrincipalId[], says: readonly AuthorityAssertion[], by: PrincipalId | null): Promise<{ readonly vote: () => Promise<void>; readonly fact: () => Promise<AuthorityFactResult | null> }> {
    this.#parts.life.assertOpen_()
    const { askForRemoval } = await import('./early-word.js'), { creator } = this.#parts.genesis
    return askForRemoval(() => this.#earlyAccess, { approver, creator, votes: this.#parts.voting.votesRead_, change: async made => this.#parts.changes.change_(await made(this.#parts.times.authorNow_(AUTHORITY_DOMAIN))) }, gone, says, by)
  }

  /** How far the removal of these devices goes: whether the logs that go by this one hear of it (`RemovalStands`). */
  removalStands(gone: readonly PrincipalId[]): Promise<RemovalStands> {
    return this.#parts.life.whileOpen_(async () => {
      const signed = await this.#signedAuthority()
      return (await import('./early-word.js')).removalStands(this.#earlyAccess, this.#showAccess, signed, gone)
    })
  }

  /** Changes whenever `#signedAuthority` may. */
  get rightsMark(): string { return `${this.#parts.status.finality(AUTHORITY_DOMAIN).finalThroughMs}/${this.#parts.votes.held_(AUTHORITY_DOMAIN)?.version ?? 0}` }

  /** Since when this device knows of a change of rights that isn't signed. */
  readonly #rightsSince: { ms: number | null } = { ms: null }
  /**
   * Where other logs go by this one (`AuthorityRegisters.askedMs`): sign the state of the authority as it is final now, if somebody's rights have changed
   * since enough of the log's signers signed one, or a day has passed (docs/SHOWN.md §1). Changes in short order get one vote. Of several who would
   * do, the others wait `waitMs` longer for the first. Returns for how long it still waits, or null.
   */
  async signRights(waitMs = 0): Promise<number | null> {
    const view = this.#parts.authority.view_, final = view === null ? null : this.#parts.decisions.decide_(AUTHORITY_DOMAIN)?.finalThroughMs ?? null, { lists } = this.#parts.roots.signers_()
    if (view === null || final === null || !(this.#parts.identity.id in (lists.get(rootsList(lists, AUTHORITY_DOMAIN))?.signers ?? {}))) return null
    if (view.latest().registers.askedMs === 0) return null
    return (await import('./early-word.js')).signRights(this.#earlyAccess, { final, waitMs, lists, since: this.#rightsSince, signed: () => this.#signedAuthority(), sign: root => this.#parts.roots.voteRoot(AUTHORITY_DOMAIN, root) })
  }

  /**
   * Show the seat of this device's person to a log that goes by this one under the name `source`: that they are in one of these audiences, by
   * the newest state signed. `whole`: from this log's first step on, for a reader that hasn't seen the last one. Where one of the owner's proofs put out a device that signs and this
   * one is in the same seat, it shows itself for that one's place by that word. Null: nothing signed says so yet.
   */
  seatFor(source: string, audiences: readonly string[], whole = false): Promise<SaidWithRows | null> {
    return this.#parts.life.whileOpen_(async () => {
      // First, or the other log would never hear that this seat lost its right
      await this.tellFollowed()
      const signed = await this.#signedAuthority()
      return (await import('./seats-between-logs.js')).seatFor(this.#earlyAccess, this.#showAccess, this.#parts.roots.signers_(), signed, source, audiences, whole)
    })
  }

  /** Whether this device's person is in by a seat in another log, and their time by it is over. */
  get owesSeat(): boolean {
    const regs = this.#parts.authority.view_?.latest().registers
    return regs !== undefined && seatOver(regs, this.#parts.identity.id, this.#parts.now())
  }

  /** Say in this log that others go by it, unless it says so already. */
  async tellFollowed(): Promise<void> {
    const regs = this.#parts.authority.view_?.latest().registers
    if (regs?.askedMs === 0 && regs.devices.has(this.#parts.identity.id)) await this.#parts.changes.submitAuthority([{ relation: 'refresh', people: [] }])
  }

  /** What a log with these registers hasn't heard of this one yet (`newsBetween`). */
  newsFor(here: AuthorityRegisters, device?: PrincipalId): Promise<readonly SaidWithRows[]> {
    return this.#parts.life.whileOpen_(async () => {
      const signed = await this.#signedAuthority()
      return (await import('./seats-between-logs.js')).newsFor(here, this.#earlyAccess, this.#showAccess, signed, device)
    })
  }

  /** Tell this log what `there`, which it goes by, says now: who lost a right they have here by it, and that this device's person has one. Returns how many entries that took. */
  async hearFrom(there: Pick<LogSession, 'newsFor' | 'tellFollowed' | 'logId'>): Promise<number> {
    const here = this.#parts.authority.view_?.latest().registers
    if (here === undefined || ![...here.sources.values()].some(({ record }) => logOf(record).startsWith(`${there.logId}/`))) return 0
    await there.tellFollowed()
    const news = await there.newsFor(here, this.#parts.identity.id)
    for (const { says, shown } of news) {
      const res = await this.#parts.changes.submitAuthority(says, { shown })
      if (!res.ok) throw Object.assign(new Error(`${res.code}: ${'reason' in res ? String(res.reason) : ''}`), { code: res.code })
    }
    return news.length
  }

  /**
   * Show another log, a page or a Space by name that this device's person has the right of the audience
   * `use.question` here (`checkNamedRight`): for the root that a signed point names, `placeMs` is the
   * point's authority time (default: the state this device has now). Null where they have it through no
   * cohort of their own: what anybody at all may do needs no proof.
   */
  showRight(use: Use, placeMs?: number): { readonly root: Uint8Array; readonly right: NamedRight } | null {
    this.#parts.life.assertOpen_()
    const view = this.#parts.authority.view_
    if (view === null) return null
    const registers = placeMs === undefined ? view.latest().registers : view.registersAt(placeMs)
    const me = deviceSubjectOf(this.#parts.identity.publicKeyHex), tree = this.#parts.authorityRoots.treeOf(registers)
    const right = tree.show(use.question, personOf(registers, me), me, placeMs ?? this.#parts.host.hostNow_())
    return right === null ? null : { root: Uint8Array.from(tree.root), right: signRight(this.#parts.logId, use, right, this.#parts.identity) }
  }
}

/** What `LogSession` hands on to `SessionSeats`. */
export type SessionSeatsCalls = Pick<SessionSeats, 'showRows' | 'signEarly' | 'askForRemoval' | 'removalStands' | 'rightsMark' | 'signRights' | 'seatFor' | 'owesSeat' | 'tellFollowed' | 'newsFor' | 'hearFrom' | 'showRight'>
