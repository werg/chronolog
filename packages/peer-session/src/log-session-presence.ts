/**
 * Members who vote while they are there, in a session (member-presence.ts): what this device heard at the call, and what it writes itself, who
 * votes next and its numbers for the draw (member-draw.ts).
 */
import type { PrincipalId } from '@chronolog/canonical'
import type { LogEntry } from '@chronolog/kernel'
import { assertionOf, capable, enrolledIn, votersFrom, type AuthorityAssertion } from './datalog-authority.js'
import { groupCount } from './group-size.js'
import type { ResolvedSettlement } from './log-anchors.js'
import type { DomainLogGenesis } from './log-session-types.js'
import type { LogAuthorityView } from './log-authority-view.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { changeOf, rightly, turnMs, TURN_MS } from './member-call.js'
import { CHAIN, openersAt } from './member-draw.js'
import { ownNumber } from './member-groups.js'
import { presentSegment, type PresenceChange } from './member-presence.js'
import { DRAW_MS, nextCall, VOTING_PERIODS } from './periods.js'
import type { VoteBook } from './vote-book.js'
import type { OpenDate } from './vote-due.js'

export interface SessionPresenceHost {
  readonly logId: string
  readonly identity: { readonly id: PrincipalId; readonly signingSeed: Uint8Array }
  now(): number
  /** Whether this device would vote in the next period, too. */
  validates(): boolean
  /** The authority as it stands, and the policy that asks for those who are there; null where none does. */
  authority(): { readonly view: LogAuthorityView; readonly genesis: DomainLogGenesis; readonly policy: ResolvedSettlement } | null
  /** The votes on the authority. */
  book(): VoteBook
  /** Through which time the authority is final here. */
  finalThroughMs(): number
  submit(assertions: AuthorityAssertion[]): Promise<unknown>
}

export class SessionPresence {
  readonly #host: SessionPresenceHost
  /** Who said at the last call that they are there, and when this device first heard it. */
  #heard = { callMs: Number.NEGATIVE_INFINITY, at: new Map<string, number>() }
  #presentWriting = false
  #opensWriting = false
  /** After one that didn't get through. */
  #opensAgainMs = Number.NEGATIVE_INFINITY
  /** When it looks again, once it found that nothing changes or that it couldn't be written. */
  #presentAgainMs = Number.NEGATIVE_INFINITY

  constructor(host: SessionPresenceHost) {
    this.#host = host
    this.hear(host.book().voters())
  }

  /** The next time that whoever is there says so, and where things stand; null where nobody asks for that. */
  call() {
    const on = this.#host.authority()
    if (on === null || on.policy.oneLiarIn === null) return null
    const { view, genesis, policy } = on, nowMs = this.#host.now(), at = nextCall(VOTING_PERIODS, nowMs)
    // Nobody could answer before there was a log
    if (at.callMs < genesis.createdAtMs) return null
    const { registers } = view.latest()
    return { ...at, policy, oneLiarIn: on.policy.oneLiarIn, genesis: authorityGenesisOf(genesis), view, registers, voters: votersFrom(registers, policy, nowMs) }
  }

  /**
   * Through what times the voters close the authority though nothing is dated there: whoever is there says so by it. And once the voters of the next period are fixed and drawn
   * nobody changes them any more, so the first entry of that period doesn't wait for the authority, and no number is said that somebody could still go by.
   * Whoever leaves closes nothing between the call and when the voters are fixed.
   */
  openDates(): OpenDate[] {
    const call = this.call(), on = this.#host.authority()
    if (call === null || on === null) return []
    const { signers, liars } = presentSegment(call.voters, call.oneLiarIn), fixedMs = call.fixedMs - VOTING_PERIODS.periodMs, stays = this.#host.validates()
    const times = [fixedMs, ...groupCount(signers.length, liars!) === 1 ? [] : [fixedMs + DRAW_MS], ...stays ? [call.callMs] : []].filter(t => t >= on.genesis.createdAtMs)
    return [
      ...times.map(t => ({ t, knownMs: t, unlisted: false, asked: true })),
      ...stays || this.#host.now() < call.callMs ? [] : [{ t: call.callMs, knownMs: call.callMs, unlisted: false, holdsMs: call.fixedMs + 1 }],
    ]
  }

  /** Votes of these came. */
  hear(voters: Iterable<string>): void {
    const nowMs = this.#host.now(), { callMs } = nextCall(VOTING_PERIODS, nowMs), book = this.#host.book()
    for (const by of voters) {
      if (book.closedThrough(by) < callMs) continue
      if (this.#heard.callMs !== callMs) this.#heard = { callMs, at: new Map() }
      if (!this.#heard.at.has(by)) this.#heard.at.set(by, nowMs)
    }
  }

  /** Whether an entry of the authority says rightly who votes next, as far as this device heard them; null where it doesn't speak of that. */
  rightly(entry: LogEntry): { readonly from: number; readonly rightly: boolean } | null {
    const change = entry.says.map(assertionOf).find((a): a is { readonly relation: 'present' } & PresenceChange => a?.relation === 'present')
    if (change === undefined) return null
    const on = this.#host.authority(), atMs = entry.head.at!, { from, callMs } = nextCall(VOTING_PERIODS, atMs), heard = this.#heard
    if (on === null || on.policy.oneLiarIn === null || change.from !== from || heard.callMs !== callMs || callMs < on.genesis.createdAtMs || atMs <= on.view.startsAtMs) return { from: change.from, rightly: false }
    const registers = on.view.registersAt(atMs)
    return { from, rightly: rightly(votersFrom(registers, on.policy, atMs), change, atMs, enrolledIn(authorityGenesisOf(on.genesis), registers, atMs), key => heard.at.get(key)) }
  }

  /** When this device next has to write something, or null. */
  dueAt(): number | null {
    const due = Math.min(this.#presentDueAt() ?? Number.POSITIVE_INFINITY, this.#opensDue()?.atMs ?? Number.POSITIVE_INFINITY)
    return Number.isFinite(due) ? due : null
  }

  /** Write what is due. */
  async look(): Promise<void> { await Promise.allSettled([this.#writePresent(), this.#writeOpens()]) }

  /** When this device next has to write who votes in the next period, or null: another one does, or it is written. */
  #presentDueAt(): number | null {
    const call = this.call(), dueMs = call === null ? null : turnMs(call.voters, this.#host.identity.id, call, VOTING_PERIODS)
    if (call === null || dueMs === null || this.#presentWriting || (this.#host.now() >= dueMs && [...call.view.entries().values()].some(entry => {
      const said = entry.head.at! > call.callMs ? this.rightly(entry) : null
      return said?.from === call.from && said.rightly
    }))) return null
    return Math.max(dueMs, this.#presentAgainMs)
  }

  /**
   * The number that this device says next (member-draw.ts), and when: the one its chain begins with, as soon as there are enough voters for groups, or the next one where
   * it is drawn. That one it says only once the authority is final up to when they are fixed, for whoever knows the numbers could pick those people.
   */
  #opensDue(): { readonly from: number; readonly first: number; readonly atMs: number } | null {
    const call = this.call(), me = this.#host.identity.id
    if (call === null || !call.voters.keys.includes(me) || this.#opensWriting) return null
    const nowMs = this.#host.now(), { registers } = call, voters = presentSegment(call.voters, call.oneLiarIn), known = registers.chains.get(me), { periodMs, noticeMs } = VOTING_PERIODS
    if (groupCount(voters.signers.length, voters.liars!) === 1 || !capable(call.genesis, registers, me, 'anchor', undefined, nowMs)) return null
    if (known === undefined || call.from > known.first + CHAIN * periodMs) return !this.#host.validates() ? null : { from: call.from, first: call.from, atMs: Math.max(nowMs, this.#opensAgainMs) }
    // Those of the period before the call's while there is time, or else, once its voters are fixed, those of the call's own
    for (const from of [call.from - periodMs, call.from]) {
      const fixedMs = from - noticeMs, atMs = Math.max(fixedMs + 1, this.#opensAgainMs)
      if (this.#host.finalThroughMs() < fixedMs) continue
      if (nowMs <= fixedMs + DRAW_MS && atMs <= fixedMs + DRAW_MS && known.from < from && openersAt(registers, voters, from, VOTING_PERIODS).includes(me)) return { from, first: known.first, atMs }
    }
    return null
  }
  async #writeOpens(): Promise<void> {
    const due = this.#opensDue(), nowMs = this.#host.now(), { logId, identity } = this.#host
    if (due === null || nowMs < due.atMs) return
    this.#opensWriting = true
    this.#opensAgainMs = nowMs + TURN_MS
    try {
      await this.#host.submit([{ relation: 'opens', from: due.from, number: ownNumber(identity.signingSeed, logId, due, VOTING_PERIODS) }])
    } finally { this.#opensWriting = false }
  }
  /** Write who comes and who goes with the next period, if it is this device's turn (`turnMs`). */
  async #writePresent(): Promise<void> {
    const dueMs = this.#presentDueAt(), nowMs = this.#host.now(), call = this.call()
    if (dueMs === null || call === null || nowMs < dueMs || nowMs > call.fixedMs) return
    this.#presentWriting = true
    this.#presentAgainMs = nowMs + TURN_MS
    try {
      const heard = this.#heard.callMs === call.callMs ? this.#heard.at : new Map<string, number>()
      const change = changeOf(call.voters, call.from, enrolledIn(call.genesis, call.registers, nowMs), call.oneLiarIn, key => heard.has(key))
      if (change !== null) await this.#host.submit([{ relation: 'present', ...change }])
    } finally { this.#presentWriting = false }
  }
}
