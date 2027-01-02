/**
 * How the ballots of an open proposal stand (docs/POWERS.md §5): whose voices count now, and how many they are. The fold decides by it (`authority-decides.ts`), and
 * whatever shows a count takes it from here too (`standOf`): what somebody said may count no more, or may be another's word. The counting itself is `decide` of
 * `@chronolog/authority`.
 */
import { agreesOf, decide, decidingOf, tally, type Enough, type RuleRow, type Says } from '@chronolog/authority'
import { fallbackOf, takenBy } from './authority-acts.js'
import type { AuthorityState } from './authority-rights.js'
import { speaksFor } from './authority-voters.js'
import { voterName } from './authority-asked.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { AuthorityRegisters, ProposalBallot, ProposalRegister } from './authority-registers.js'
import { equal } from './domain-records.js'

/** How many of the log's signers it takes now (`need: 'signers'`). */
export const signersNeed = ({ signers }: Pick<AuthorityRegisters, 'signers'>): number => signers.need ?? 1

/** Whether an `agree` is for all that is said: it has each statement by its name or its act, and of settings every part. */
export function isFor({ acts }: Enough, said: readonly AuthorityAssertion[], regs: AuthorityRegisters): boolean {
  if (acts === undefined) return true
  const names = (act: string): boolean => acts.includes(act) || acts.includes(act.split(':', 1)[0]!)
  return said.every(a => {
    if (acts.includes(a.relation)) return true
    const taken = takenBy(a, regs) ?? []
    return taken.length > 0 && taken.every(({ acts: of }) => of.length > 0 && (a.relation === 'settings' ? of.every(names) : of.some(names)))
  })
}
/** Whether anybody can vote by this way. */
export const isOpen = (roll: readonly string[] | number): boolean => (typeof roll === 'number' ? roll : roll.length) > 0
/** How enough agree to a proposal by a rule: as it says, or, where those who stand by propose, as it would with them in the place of its people (`fallbackOf`), and by no other way. */
export function agreesFor({ fallback }: Pick<ProposalRegister, 'fallback'>, rule: RuleRow): readonly Enough[] {
  const ways = agreesOf(rule), instead = fallback === true ? fallbackOf(rule) : null
  // What they propose is a rule, whatever the people whose place they take decide about. (A way in which nobody stands by has no ballot, as one that one entry meets has none)
  return instead === null ? ways : agreesOf(instead).map((enough, i) => { const { acts: _, ...rest } = enough; return ways[i]!.fallback === undefined ? { ...enough, together: true } : rest })
}

/** Since when a ballot takes voices: since it was proposed, or since its rule came in. */
export const openedAt = (p: Pick<ProposalRegister, 'proposedAtMs'>, rule: Pick<RuleRow, 'made'>): number => Math.max(p.proposedAtMs, rule.made.atMs)
/** The voices that count for one way of a ballot now: of those who were on its roll and still count by the rule, one each. */
function voicesIn(state: AuthorityState, p: ProposalRegister, rule: RuleRow, enough: Enough, roll: readonly string[], nowMs: number): ReadonlyMap<string, Says> {
  const on = new Set(roll), own = new Map<string, Says>(), lent = new Map<string, Says[]>()
  for (const [who, { by, says }] of Object.entries(p.voices)) {
    const as = by.map(key => speaksFor(state, rule, enough, key, p.assertions, nowMs)).find(name => name !== null && on.has(name))
    if (as === undefined || as === null) continue
    if (as === who) own.set(as, says)
    else lent.set(as, [...lent.get(as) ?? [], says])
  }
  // Agents speak for somebody who says nothing themselves, and say nothing where they don't say the same
  for (const [person, [first, ...others]] of lent) if (!own.has(person) && others.every(says => equal(says, first))) own.set(person, first!)
  if (![...own.values()].some(says => typeof says === 'object')) return own
  // Somebody has a name at each place, and whoever hands their voice on may say any of them
  const names = new Map(p.ballots.flatMap(({ at, rolls }) => rolls.flatMap(people => (typeof people === 'number' ? [] : people.map(who => [voterName(state.genesis.logId, at, who), who] as const)))))
  return new Map([...own].map(([who, says]) => [who, typeof says === 'object' ? { for: names.get(says.for) ?? '' } : says]))
}

/** How one way of a ballot stands: what those say who count by it now, each once, with the voices that others handed to them. */
export interface Stands extends Readonly<ReturnType<typeof tally>> {
  /** Its place in `rolls` of the ballot, and what it asks for. */
  readonly way: number
  readonly enough: Enough
  /** Passed, can't any more, or still open. */
  readonly is: 'passed' | 'refused' | 'open'
  /** How many could vote when the ballot was opened. */
  readonly people: number
}
/** How a ballot stands by each way that is for what is proposed and that anybody can vote by. Where the voices stand elsewhere, it counts none: what comes of them is shown (`readOutcome`). */
export function standOf(state: AuthorityState, p: ProposalRegister, ballot: ProposalBallot, nowMs = state.regs.timeMs): readonly Stands[] {
  const { regs } = state, rule = regs.rules.get(ballot.rule)
  return rule === undefined ? [] : agreesFor(p, rule).flatMap((enough, way): Stands[] => {
    const roll = ballot.rolls[way]
    if (roll === undefined || !isOpen(roll) || !isFor(enough, p.assertions, regs)) return []
    if (typeof roll === 'number') return [{ way, enough, is: ballot.passed?.way === way ? 'passed' : 'open', people: roll, yes: 0, no: 0, abstain: 0 }]
    const voices = voicesIn(state, p, rule, enough, roll, nowMs)
    return [{ way, enough, is: decide(decidingOf(enough, signersNeed(regs)), { people: roll.length, openedMs: openedAt(p, rule), nowMs, voices }), people: roll.length, ...tally(voices) }]
  })
}
