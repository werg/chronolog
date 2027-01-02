import { PAGE } from '@chronolog/authority'
/**
 * Members who validate while they are there, in a session (member-draw.ts): this device says that it would, shows its number at the call, passes on those of others, and
 * writes who was there when it is its turn.
 *
 * The numbers go from device to device over links, to whoever votes now, and over the service's relay where no link leads to one of those. Each proves itself, so
 * nobody has to be trusted on the way.
 */
import { bytesToHex, concatBytes, hexToBytes, type PrincipalId } from '@chronolog/canonical'
import type { LogEntry } from '@chronolog/kernel'
import { assertionOf } from './authority-fold.js'
import { rulesOf, validatesFor, votersFrom } from './authority-asked.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { ResolvedSettlement } from './log-anchors.js'
import type { DomainLogGenesis } from './log-session-types.js'
import type { LogAuthorityView } from './log-authority-view.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { presenceDue, rightly, turnMs, TURN_MS } from './member-call.js'
import { askedAt, CHAIN, isNumber, ownNumber, type Asked, type Presence } from './member-draw.js'
import { nextCall, VOTING_PERIODS } from './periods.js'
import type { TagLink, TagRelay } from './log-session-tags.js'
import type { OpenDate } from './vote-due.js'

/** One device's number: its id, and the number. */
const ONE = 64
/** To so many voters the relay takes a number at once, where no link leads to one: one of them who is honest passes it on. */
const RELAYED = 8

export interface SessionPresenceHost {
  readonly logId: string
  readonly identity: { readonly id: PrincipalId; readonly signingSeed: Uint8Array }
  now(): number
  /** Whether this device would vote in the next period, too. */
  validates(): boolean
  /** The authority as it stands, and the policy that asks for those who are there; null where none does. */
  authority(): { readonly view: LogAuthorityView; readonly genesis: DomainLogGenesis; readonly policy: ResolvedSettlement } | null
  /** The links there are now. */
  links(): Iterable<TagLink>
  relay(): TagRelay | null
  submit(assertions: AuthorityAssertion[]): Promise<unknown>
}

export class SessionPresence {
  readonly #host: SessionPresenceHost
  /** The numbers shown for the period from `from` on, and when this device first heard each. */
  #heard = { from: Number.NEGATIVE_INFINITY, numbers: new Map<PrincipalId, string>(), at: new Map<string, number>() }
  /** What each link has brought or been given of these. */
  #given = new WeakMap<object, Set<string>>()
  #relayed = false
  #writing = false
  /** When it looks again, once it found that nothing changes or that an entry couldn't be written. */
  #presentAgainMs = Number.NEGATIVE_INFINITY
  #standsAgainMs = Number.NEGATIVE_INFINITY

  constructor(host: SessionPresenceHost) { this.#host = host }

  /** The next call, and where things stand; null where nobody is asked. */
  call() {
    const on = this.#host.authority()
    if (on === null || on.policy.oneLiarIn === null) return null
    const { view, policy } = on, nowMs = this.#host.now(), at = nextCall(VOTING_PERIODS, nowMs)
    // Nobody could answer before there was a log
    if (at.callMs < on.genesis.createdAtMs) return null
    const { registers } = view.latest(), voters = votersFrom(registers, policy, nowMs)
    return { ...at, policy, genesis: authorityGenesisOf(on.genesis), view, registers, voters, asked: askedAt(registers.validators, voters, at.from, VOTING_PERIODS.periodMs) }
  }

  /** Through what times the voters close the authority though nothing is dated there: whom the call asks has to be settled before it, and who votes before the period begins. */
  openDates(): OpenDate[] {
    const call = this.call(), on = this.#host.authority()
    if (call === null || on === null) return []
    return [call.fixedMs - VOTING_PERIODS.periodMs, call.standsMs].filter(t => t >= on.genesis.createdAtMs).map(t => ({ t, knownMs: t, unlisted: false, asked: true, byTag: true }))
  }

  /** What one of the links, or the relay, brought: devices with their numbers, `ONE` bytes each. What is new and right goes on to others. */
  take(link: object, from: number, said: Uint8Array): void {
    const call = this.call()
    if (call?.from !== from || said.length % ONE !== 0 || said.length > ONE * 2 * call.asked.devices.length || this.#host.now() < call.callMs) return
    const asked = new Map(call.asked.devices.map(d => [d.key, d])), given = this.#givenTo(link, from)
    let fresh = false
    for (let at = 0; at < said.length; at += ONE) {
      const key = bytesToHex(said.subarray(at, at + 32)) as PrincipalId, number = bytesToHex(said.subarray(at + 32, at + ONE)), device = asked.get(key)
      if (device === undefined || this.#heard.numbers.has(key) || !isNumber(device, number, from, VOTING_PERIODS.periodMs)) continue
      this.#hear(from, key, number)
      given.add(key)
      fresh = true
    }
    if (fresh) this.tell()
  }
  #hear(from: number, key: PrincipalId, number: string): void {
    this.#at(from).numbers.set(key, number)
    this.#heard.at.set(key, this.#host.now())
  }
  #at(from: number) {
    if (this.#heard.from !== from) { this.#heard = { from, numbers: new Map(), at: new Map() }; this.#given = new WeakMap(); this.#relayed = false }
    return this.#heard
  }
  #givenTo(link: object, from: number): Set<string> {
    this.#at(from)
    let given = this.#given.get(link)
    if (given === undefined) this.#given.set(link, given = new Set())
    return given
  }

  /** Give the voters linked here what they haven't got of it. Where none is, everybody linked passes it on, and the relay takes this device's own. */
  tell(): void {
    const call = this.call()
    if (call === null || this.#heard.from !== call.from || this.#heard.numbers.size === 0) return
    const voters = new Set(call.voters.groups[0]), all = [...this.#host.links()], linked = all.filter(({ peer }) => voters.has(peer)), { id } = this.#host.identity
    for (const link of linked.length > 0 ? linked : all) {
      const given = this.#givenTo(link, call.from), rest = [...this.#heard.numbers].filter(([key]) => !given.has(key))
      if (rest.length === 0) continue
      for (const [key] of rest) given.add(key)
      link.sendHere({ from: call.from, said: concatBytes(...rest.flatMap(([key, number]) => [hexToBytes(key), hexToBytes(number)])) })
    }
    const own = this.#heard.numbers.get(id), relay = linked.length > 0 || own === undefined || this.#relayed ? null : this.#host.relay()
    const there = relay === null ? [] : [...relay.online()].filter(key => key !== id && voters.has(key)).slice(0, RELAYED)
    if (there.length === 0) return
    this.#relayed = true
    relay!.send(there.map(to => ({ to, from: call.from, said: concatBytes(hexToBytes(id), hexToBytes(own!)) })))
  }

  /** Whether an entry of the authority says rightly who was there, as far as this device heard them; null where it doesn't speak of that. */
  rightly(entry: LogEntry): { readonly from: number; readonly rightly: boolean } | null {
    const said = entry.says.map(assertionOf).find((a): a is { readonly relation: 'present' } & Presence => a?.relation === 'present')
    if (said === undefined) return null
    const on = this.#host.authority(), atMs = entry.head.at!, { from, callMs } = nextCall(VOTING_PERIODS, atMs), heard = this.#heard
    if (on === null || on.policy.oneLiarIn === null || said.from !== from || heard.from !== from || callMs < on.genesis.createdAtMs || atMs <= on.view.startsAtMs) return { from: said.from, rightly: false }
    const before = on.view.registersAt(atMs - 1), asked: Asked = askedAt(before.validators, votersFrom(before, on.policy, atMs), from, VOTING_PERIODS.periodMs)
    return { from, rightly: rightly(asked, said, atMs, key => heard.at.get(key)) }
  }

  /** When this device next has to do something, or null. */
  dueAt(): number | null {
    const call = this.call()
    if (call === null) return null
    const due = Math.min(this.#answers(call) ? call.callMs : Number.POSITIVE_INFINITY, this.#presentDueAt() ?? Number.POSITIVE_INFINITY, this.#stands(call) ? Math.max(this.#host.now(), this.#standsAgainMs) : Number.POSITIVE_INFINITY)
    return Number.isFinite(due) ? due : null
  }
  /** Do what is due. */
  async look(): Promise<void> {
    const call = this.call(), nowMs = this.#host.now(), { logId, identity } = this.#host, { periodMs } = VOTING_PERIODS
    if (call === null) return
    if (nowMs >= call.callMs) {
      const own = this.#answers(call) ? call.registers.validators.standing.get(identity.id) : undefined
      if (own !== undefined) this.#hear(call.from, identity.id, ownNumber(identity.signingSeed, logId, own.first, call.from, periodMs))
      this.tell()
    }
    if (this.#writing) return
    this.#writing = true
    try {
      if (this.#stands(call) && nowMs >= this.#standsAgainMs) {
        this.#standsAgainMs = nowMs + TURN_MS
        const from = nowMs < call.standsMs ? call.from : call.from + periodMs
        await this.#host.submit([{ relation: 'stands', from, number: ownNumber(identity.signingSeed, logId, from, from, periodMs) }])
      }
      await this.#writePresent()
    } finally { this.#writing = false }
  }

  /** Whether this device has a number to show at the call that it hasn't shown yet. */
  #answers(call: NonNullable<ReturnType<SessionPresence['call']>>): boolean {
    const { id } = this.#host.identity
    return this.#host.validates() && call.asked.devices.some(d => d.key === id) && !(this.#heard.from === call.from && this.#heard.numbers.has(id))
  }
  /** Whether this device would validate and hasn't said so, or its chain has come to its end. */
  #stands({ genesis, registers, from }: NonNullable<ReturnType<SessionPresence['call']>>): boolean {
    const { id } = this.#host.identity, known = registers.validators.standing.get(id)
    return this.#host.validates() && (known === undefined || from > known.first + CHAIN * VOTING_PERIODS.periodMs) && validatesFor(genesis, registers, id, PAGE, this.#host.now()) !== null
  }

  /** When this device next has to write who was there, or null: another one does, or it is written. */
  #presentDueAt(): number | null {
    const call = this.call(), dueMs = call === null ? null : turnMs(call.voters, this.#host.identity.id, call, VOTING_PERIODS)
    if (call === null || dueMs === null || (this.#host.now() >= dueMs && [...call.view.entries().values()].some(entry => {
      const said = entry.head.at! > call.callMs ? this.rightly(entry) : null
      return said?.from === call.from && said.rightly
    }))) return null
    return Math.max(dueMs, this.#presentAgainMs)
  }
  async #writePresent(): Promise<void> {
    const dueMs = this.#presentDueAt(), nowMs = this.#host.now(), call = this.call()
    if (dueMs === null || call === null || nowMs < dueMs || nowMs > call.fixedMs) return
    this.#presentAgainMs = nowMs + TURN_MS
    const { registers, voters, genesis, from, policy } = call, numbers = this.#heard.from === from ? this.#heard.numbers : new Map<string, string>()
    const said = presenceDue(registers.validators, voters, from, numbers, (key, person) => validatesFor(genesis, registers, key, PAGE, nowMs) === person, rulesOf(policy))
    if (said !== null) await this.#host.submit([{ relation: 'present', ...said }])
  }
}
