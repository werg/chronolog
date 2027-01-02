/**
 * What would come of a change if somebody made it, tried on the log's authority as it is now. So whoever asks why something is refused is told of no way out that the log would refuse
 * too (`log-application-why.ts`). It loads with the first such question.
 */
import { isSomebody, type Enough, type Place, type RowId, type Rule, type Who } from '@chronolog/authority'
import type { PrincipalId } from '@chronolog/canonical'
import { isAgentAccount, isJoined, seatDevices } from './authority-asked.js'
import { triedAs } from './authority-fold.js'
import { withheldFrom, type AuthorityRegisters } from './authority-registers.js'
import { actsAs, authorityStateOf, holdersOf, type AuthorityState } from './authority-rights.js'
import type { AuthorityCheck } from './authority-sources.js'
import type { AuthorityAssertion, AuthorityGenesis } from './authority-statements.js'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import type { AuthorityAt } from './log-authority-view.js'

/** At most so many people are tried for one change. */
const MOST = 8
const MINUTE = 60_000, HOUR = 60 * MINUTE, DAY = 24 * HOUR

/** Who can do something, and by which rules others have to agree to it then. */
export interface Able { readonly by: readonly Who[]; readonly asks: readonly RowId[] }

export class Trials {
  readonly genesis: AuthorityGenesis
  readonly regs: AuthorityRegisters
  readonly state: AuthorityState
  /** The log's time, or the device's if that is later: what ended since the last change has ended. */
  readonly nowMs: number
  readonly #decides: NonNullable<AuthorityCheck['decides']>

  constructor({ registers, state, timeMs }: AuthorityAt, decides: NonNullable<AuthorityCheck['decides']>) {
    this.genesis = state.genesis
    this.regs = registers
    this.state = state
    this.nowMs = timeMs
    this.#decides = decides
  }
  static async of(at: AuthorityAt, clockMs: number): Promise<Trials> { return new Trials({ ...at, timeMs: Math.max(at.timeMs, clockMs) }, await import('./authority-decides.js')) }

  /** A key by which somebody could say something of the authority now: one of their confirmed devices, or an agent's. Null: they have none. */
  deviceOf(who: Who): PrincipalId | null {
    const { regs, state } = this, agent = who.startsWith('acct:') ? regs.agents.get(who.slice(5))?.key : undefined
    const keys = who.startsWith('pid:') ? [principalOfSubject(who)] : [...(agent == null ? [] : [agent]), ...seatDevices(regs, who).map(principalOfSubject)]
    return keys.find(key => isJoined(regs, key) && actsAs(state, deviceSubjectOf(key)) !== null && withheldFrom(regs, deviceSubjectOf(key)) === null) ?? null
  }

  /** Who may be worth a try: `first`, and then whoever has one of these words on its target. People come before agents, and nobody without a key. */
  people(first: readonly Who[], ...held: readonly (readonly [word: string, target: string])[]): readonly Who[] {
    const holders = held.flatMap(([word, target]) => holdersOf(this.state, word, target, this.nowMs)).filter(isSomebody)
    const agents = holders.filter(who => this.isAgent(who)), all = [...first, ...holders.filter(who => !this.isAgent(who)), ...agents]
    return [...new Set(all)].filter(who => this.deviceOf(who) !== null).slice(0, MOST)
  }
  isAgent(who: Who): boolean { return who.startsWith('acct:') && isAgentAccount(this.regs, who.slice(5)) }

  /** Which of `people` the log lets say this, by what others have to agree to it: first where nobody has to. `good`: what has to hold after it. */
  able(assertions: readonly AuthorityAssertion[], people: readonly Who[], good: (after: AuthorityState) => boolean = () => true): readonly Able[] {
    const ways = new Map<string, { readonly by: Who[]; readonly asks: readonly RowId[] }>()
    for (const who of people) {
      const key = this.deviceOf(who), made = key === null ? null : triedAs(this.genesis, this.regs, key, assertions, this.nowMs, this.#decides)
      if (made?.ok !== true || !good(authorityStateOf(this.genesis, made.registers))) continue
      const same = made.asks.join(), way = ways.get(same)
      if (way === undefined) ways.set(same, { by: [who], asks: made.asks })
      else way.by.push(who)
    }
    return [...ways.values()].sort((a, b) => a.asks.length - b.asks.length)
  }

  // For people to read

  /** What somebody or a set is called. */
  name(who: Who): string {
    const { regs } = this, subject = actsAs(this.state, who) ?? who, named = regs.displayNames.get(subject) ?? regs.displayNames.get(who)
    if (named !== undefined) return named
    return SETS[subject] ?? (subject.startsWith('pid:') ? `the key ${subject.slice(4, 12)}` : subject.startsWith('has:') ? `those with \`${subject.slice(4)}\`` : subject.replace(/^acct:(?:(?:agent|mcp):)?/u, ''))
  }
  names(all: readonly Who[], last = 'or'): string {
    const called = [...new Set(all.map(who => this.name(who)))], some = called.slice(0, 3), more = called.length - some.length
    return some.length === 0 ? 'nobody' : more > 0 ? `${some.join(', ')} ${last} ${more} more` : some.length === 1 ? some[0]! : `${some.slice(0, -1).join(', ')} ${last} ${some.at(-1)!}`
  }
  /** What a rule takes. */
  takes({ ways }: Pick<Rule, 'ways'>): string {
    return ways.length === 0 ? 'nobody does it' : ways.map(way => (typeof way === 'object' ? this.#enough(way.agree) : WAYS[way])).join(', or ')
  }
  #enough({ of, need, waitMs }: Enough): string {
    const many = need === 'signers' ? 'as many as sign for the log' : typeof need === 'number' ? String(need) : `more than ${need.part.join('/')}${need.of === 'voices' ? ' of the voices' : ''}`
    return `${many} of ${this.names(of, 'and')} ${need === 1 ? 'agrees' : 'agree'}${waitMs === undefined ? '' : `, and then ${lasting(waitMs)} go by`}`
  }
  /** What these rules take, in a sentence without its end. */
  asked(ids: readonly RowId[]): string { return ids.flatMap(id => this.regs.rules.get(id) ?? []).map(rule => `${at(rule.at)} ${this.takes(rule)}`).join('; ') }
}

const SETS: Readonly<Record<string, string>> = { '@anyone': 'anybody', '@signed-in': 'whoever is signed in', '@unnamed': 'whoever was given nothing by name', '@joined': 'whoever has joined', '@owner': 'the owner of the topic', '@signers': 'who signs for the log' }
const WAYS = { here: 'whoever was given it there', above: 'whoever governs above', named: 'whoever was given `read` by name' } as const
/** `at crm`, or `on the whole log`. */
export const at = (place: Place): string => (place === '/' ? 'on the whole log' : `at ${place}`)
export const lasting = (ms: number): string => {
  const [n, unit] = ms % DAY === 0 ? [ms / DAY, 'day'] : ms % HOUR === 0 ? [ms / HOUR, 'hour'] : [ms / MINUTE, 'minute']
  return `${n} ${unit}${n === 1 ? '' : 's'}`
}
