/**
 * Several people where a statement takes one name (docs/POWERS.md §2.5). A call may say a list of them, or what fills a group. Here a group is made of that, and the statement gets its name.
 * The log itself never holds a list.
 */
import { ACCOUNTS, agreesOf, isPlaceOfNames, nameAt, nearestName, NEVER, placeOfNamed, setOf, SIGNED_IN, subjectKind, wayTo, type Enough, type Filled, type Place, type Rule, type RowId, type Way, type Who } from '@chronolog/authority'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { subjectOf } from './asked-right.js'
import { personOf } from './authority-members.js'
import { memberIndex, whoAt, type AuthorityRegisters } from './authority-registers.js'
import type { AuthorityAssertion } from './authority-statements.js'

/** What fills a group by itself: whoever signs in, whoever another log has in an audience, or whoever has a link. */
export type Filling = Exclude<Filled, 'by hand'>
/** Somebody or a group by name, several people, or what fills a group. */
export type SaidWho = Who | readonly Who[] | Filling
/** `Enough` as an app says it. */
export type SaidEnough = Omit<Enough, 'of' | 'stop' | 'fallback'> & { readonly of: SaidWho; readonly stop?: SaidWho; readonly fallback?: SaidWho }
export type SaidWay = Exclude<Way, { readonly agree: Enough }> | { readonly agree: SaidEnough }
/** A rule as an app says it. `instead`: the one whose place it takes. */
export type SaidRule = Omit<Rule, 'to' | 'ways'> & { readonly to?: SaidWho; readonly ways: readonly SaidWay[]; readonly instead?: RowId }

/** What a group is made for. It is in its name, so those who decide and those who are given something are two groups, also where they are the same people. */
type For = 'deciders' | 'checkers' | 'people'

/** The groups that one call needs. `regs`: the log as it is; without it (a log that is only about to begin) none is there yet. */
export class InlineGroups {
  /** What makes the groups that aren't there. It goes before the statement that names them, in the same entry. */
  readonly says: AuthorityAssertion[] = []
  /** What somebody may not have meant. */
  readonly warnings: string[] = []
  readonly #regs: AuthorityRegisters | undefined
  /** The groups of this call, each with how many were put into it, or null where a proof fills it. */
  readonly #sizes = new Map<string, number | null>()

  constructor(regs?: AuthorityRegisters) { this.#regs = regs }

  /** The names of the groups that stand for what was said without one. */
  get names(): readonly string[] { return [...this.#sizes.keys()] }
  /** How many there are in a group by this call. 0: it says nothing of it. Null: whoever shows a proof, and nobody has counted them. */
  sizeOf(group: Who): number | null { const size = this.#sizes.get(group); return size === undefined ? 0 : size }

  /**
   * The one name for `said` at a place. Who is in a new group says its name, so the same people get the same group each time. Once somebody changed who is in that, it stands for others, and the
   * same people get another one.
   */
  name(said: SaidWho, at: Place, purpose: For): Who {
    if (typeof said === 'string') return subjectOf(said)
    const place = [...wayTo(at)].reverse().find(isPlaceOfNames) ?? '/'
    if (!Array.isArray(said)) return this.#filled(said as Filling, place, purpose)
    const all = [...new Set((said as readonly Who[]).map(who => this.#member(who, at)))].sort(), [first] = all
    if (first === undefined) throw problem('nobody is named')
    return all.length === 1 && (said as readonly Who[]).length === 1 ? subjectOf((said as readonly Who[])[0]!) : this.#group(place, purpose, all, all.length, () => all.map(member => ({ relation: 'group_member', at: place, group: '', member })))
  }

  #member(who: Who, at: Place): Who {
    const subject = subjectOf(who), kind = subjectKind(subject), regs = this.#regs
    if (kind === 'group') return regs === undefined ? subject : whoAt(regs, subject, at)
    if (kind !== 'device' && kind !== 'account') throw problem(`${who} is no member of a group: keys, accounts and groups are`)
    const person = regs === undefined || kind !== 'device' ? subject : personOf(regs, subject)
    if (person !== subject) this.warnings.push(`${subject} is a device of ${person}: in a group it stands for that person, with all of their devices. Name it alone to mean the key.`)
    return person
  }

  #filled(filled: Filling, place: Place, purpose: For): Who {
    const regs = this.#regs, full: Filling = 'log' in filled && regs !== undefined ? { ...filled, log: nearestName(name => regs.sources.has(name), filled.log, place) ?? filled.log } : filled
    const set = setOf(full)!
    // Whoever signs in has a group from the start of the log, mostly
    if (set === SIGNED_IN && purpose === 'people' && regs !== undefined && this.#holds(ACCOUNTS, [set])) return ACCOUNTS
    return this.#group(place, purpose, [set], null, () => [{ relation: 'group', at: place, group: '', filled }])
  }

  /** Whether just these are in a group, for good. */
  #holds(group: string, all: readonly string[]): boolean {
    const has = this.#regs === undefined ? undefined : memberIndex(this.#regs).members.get(group)
    return has !== undefined && has.size === all.length && all.every(who => has.get(who) === NEVER)
  }
  #isFree(group: string): boolean {
    const regs = this.#regs
    if (regs === undefined) return true
    const { members, memberOf } = memberIndex(regs), named = [...regs.rules.values()].flatMap(rule => [rule.to, ...agreesOf(rule).flatMap(({ of, stop, fallback }) => [of, stop, fallback])])
    return (members.get(group)?.size ?? 0) === 0 && (memberOf.get(group)?.length ?? 0) === 0 && !regs.powerOf.has(group) && !named.includes(group) &&
      ![...regs.lawPolicy.values()].some(({ checkers }) => checkers === group)
  }

  /** The group of just these, made if there is none. */
  #group(place: Place, purpose: For, all: readonly string[], size: number | null, makes: () => readonly (Extract<AuthorityAssertion, { readonly relation: 'group' | 'group_member' }>)[]): string {
    const base = `grp:${purpose}-${bytesToHex(sha256Sync(utf8(all.join('\n')))).slice(0, 16)}`
    for (let n = 1; ; n++) {
      const group = n === 1 ? base : `${base}-${n}`, full = nameAt(group, place)
      const made = this.#sizes.has(full), holds = this.#holds(full, all)
      if (!made && !holds && !this.#isFree(full)) continue
      if (!made) {
        this.#sizes.set(full, size)
        if (!holds) this.says.push(...makes().map(says => ({ ...says, group: placeOfNamed(full).name })))
      }
      return full
    }
  }

  /** A rule that names each of them once. */
  rule({ to, ways, instead, ...rule }: SaidRule): Rule & { readonly instead?: RowId } {
    const deciders = (who: SaidWho): Who => this.name(who, rule.at, 'deciders')
    return {
      ...rule, ...(instead === undefined ? {} : { instead }), ...(to === undefined ? {} : { to: this.name(to, rule.at, 'people') }),
      ways: ways.map((way): Way => {
        if (typeof way !== 'object') return way
        const { of, stop, fallback, ...enough } = way.agree
        return { agree: { ...enough, of: deciders(of), ...(stop === undefined ? {} : { stop: deciders(stop) }), ...(fallback === undefined ? {} : { fallback: deciders(fallback) }) } }
      }),
    }
  }
}

const problem = (text: string): Error => Object.assign(new Error(`GROUP_INVALID: ${text}`), { code: 'GROUP_INVALID' })
