/**
 * The rules of a log (docs/POWERS.md §2.3, §5) as a session and an app ask about them: which stand on the way to a place, which of them are asked there,
 * and how long it takes at least before something is different. It reads and writes rules and judges nothing: whether an act passes say the rights
 * module (`authority-rights.ts`) and whoever counts (`authority-decides.ts`).
 */
import { ACTS, agreesOf, decidingOf, ENTERS, fewest, governsItself, ruleProblem, sealed, wayTo, type Enough, type Held, type Place, type RowId, type Rule, type RuleRow, type Way } from '@chronolog/authority'
import { rulesOnTheWay, type RuleRegisters } from './authority-acts.js'
import type { AuthorityAssertion } from './datalog-authority.js'

const TOP: Place = '/'

const isAct = (held: Held): boolean => (ACTS as readonly string[]).includes(held)
/** What a rule can name so that it holds back `held`: itself, `registry` for `registry:<name>`, and the word that the act takes. */
export function namesOf(held: Held): readonly Held[] {
  const act = /^(?:registry|words)(?=:)/u.exec(held)?.[0] ?? held
  return [...new Set([held, act, ...(act === 'release' || act === 'rebind' ? ['bind'] : isAct(act) && act !== 'renew' ? ['govern'] : [])])]
}
/** Whether `rule` holds back `held` from whoever has it. One with `to` holds back giving it, and nothing else. */
export function holdsBack(rule: Pick<Rule, 'may' | 'to'>, held: Held): boolean {
  const names = namesOf(held)
  // `*` is every word, and neither an act nor coming in
  return rule.to === undefined && (names.some(name => rule.may.includes(name)) || (rule.may.includes('*') && names.some(name => name !== ENTERS && !isAct(name) && !name.includes(':'))))
}

/**
 * The rules that somebody has to meet for `held` at `at`, whose power was given at `given` (a place on the way): those from the nearest place that governs itself down,
 * for a power from above it those above too, and a sealed one always.
 */
export function rulesAsked(regs: RuleRegisters, held: Held, at: Place, given: Place = at): readonly RuleRow[] {
  const way = wayTo(at), depth = (place: Place): number => way.indexOf(place), all = rulesOnTheWay(regs, at)
  const own = Math.max(0, ...all.filter(governsItself).map(rule => depth(rule.at)))
  return all.filter(rule => holdsBack(rule, held) && (depth(rule.at) >= own || depth(given) < own || sealed(rule)))
}

/** Whether nobody at all can do `held` at `at` as long as the rules stay as they are. */
export const isSealedAt = (regs: RuleRegisters, held: Held, at: Place): boolean => rulesOnTheWay(regs, at).some(rule => sealed(rule) && holdsBack(rule, held))

/** Whether whoever comes in by themselves waits for an approval. `named`: somebody gave them `read` by name. */
export const waitsToEnter = (regs: RuleRegisters, named: boolean): boolean =>
  (regs.ruleAt.get(TOP) ?? []).some(id => { const rule = regs.rules.get(id); return rule !== undefined && holdsBack(rule, ENTERS) && !(named && rule.ways.includes('named')) })

/** Whoever has one of these can change what holds at a place. */
const CHANGES_RULES: readonly Held[] = ['bind', 'govern', 'seal']
/**
 * How long it takes at least until somebody, wherever their power is from, can change who governs at `at` or what runs there: what people are promised there,
 * from `/` down. 0 where somebody can do it at once, and null where nobody can at all.
 */
export function shortestWaitMs(regs: RuleRegisters, at: Place): number | null {
  const way = wayTo(at)
  const takes = (rule: RuleRow, given: Place): number => {
    const over = way.indexOf(given) - way.indexOf(rule.at)
    return Math.min(Number.POSITIVE_INFINITY, ...rule.ways.map(w => (typeof w === 'object' ? w.agree.waitMs ?? 0 : (w === 'here' && over >= 0) || (w === 'above' && over < 0) ? 0 : Number.POSITIVE_INFINITY)))
  }
  const least = Math.min(...CHANGES_RULES.flatMap(held => way.map(given => Math.max(0, ...rulesAsked(regs, held, at, given).map(rule => takes(rule, given))))))
  return least === Number.POSITIVE_INFINITY ? null : least
}

/** One way of a rule, with the people whom it takes. */
export type DecidingWay = { readonly way: 'here' | 'above' | 'named' } | {
  readonly way: 'agree'
  readonly agree: Enough
  /** Who counts now: people, and agents that it names or counts by the head. */
  readonly people: readonly string[]
  /** How many of them it takes at least. More than there are: they can't agree as things are. */
  readonly need: number
  readonly waitMs: number
}
/** Who decides about something at a place (`LogApplicationSession.whoDecides`). */
export interface WhoDecides {
  /** All of them have to be met, each by one of its ways: none, and whoever has the word does it alone. One without ways is sealed. */
  readonly rules: readonly (Pick<RuleRow, 'id' | 'at' | 'may' | 'fixed'> & { readonly ways: readonly DecidingWay[] })[]
  /** `shortestWaitMs`. */
  readonly shortestWaitMs: number | null
}

// What an app writes

const sorted = <T extends string>(of: readonly T[]): readonly T[] => [...new Set(of)].sort()
const SETS = ['of', 'acts', 'keys', 'stop', 'fallback'] as const
/** A way of a rule: enough of these people agree. Names come in any order. */
export const agree = (enough: Enough): Way => ({ agree: { ...enough, ...Object.fromEntries(SETS.flatMap(name => (enough[name] === undefined ? [] : [[name, sorted<string>(enough[name])]]))) } })

/** A rule as an app gives it. `instead`: the one whose place it takes. */
export type RuleParams = Rule & { readonly instead?: RowId }
/** The statement that writes a rule. Throws (`RULE_INVALID`) where it is none. */
export function ruleStatement({ instead, ...given }: RuleParams): Extract<AuthorityAssertion, { readonly relation: 'rule' }> {
  const { at, may, to, ways, fixed } = given, rule: Rule = { at, may: sorted(may), ...(to === undefined ? {} : { to }), ways: ways.map(way => (typeof way === 'object' ? agree(way.agree) : way)), ...(fixed === undefined ? {} : { fixed }) }
  const problem = ruleProblem(rule)
  if (problem !== null) throw Object.assign(new Error(`RULE_INVALID: ${problem}`), { code: 'RULE_INVALID' })
  return { relation: 'rule', ...rule, ...(instead === undefined ? {} : { instead }) }
}

/** Who is there for a rule: how many count by each of its ways, and how many of the log's signers it takes for a step. */
export interface PeopleThere { readonly voters: (enough: Enough) => number; readonly signers: number }
/** What somebody should know before they write `rule`, since it can't be taken back or may shut them out, or too few are there to meet it. It is theirs to write all the same. */
export function ruleWarnings(rule: Rule, there?: PeopleThere): readonly string[] {
  const out: string[] = [], root = rule.at === TOP, people = agreesOf(rule)
  if (sealed(rule)) out.push(root ? 'Nobody can ever lift this.' : 'Only whoever governs above can lift this.')
  else if (rule.fixed === true) out.push(root ? 'Nobody can ever change or end this rule.' : 'Only whoever governs above can change or end this rule.')
  if (there !== undefined) for (const enough of people) {
    const count = there.voters(enough), need = fewest(decidingOf(enough, there.signers), count)
    if (need > count) out.push(`As things are nobody can agree by it: it takes ${need}, and ${count === 0 ? 'nobody counts' : count === 1 ? 'one person counts' : `${count} count`} there.`)
  }
  if (!governsItself(rule) || rule.ways.length !== people.length || people.length === 0) return out
  if (people.every(({ of, need }) => need === 1 && of.length === 1 && /^(?:acct|pid):/u.test(of[0]!))) out.push('One person alone decides about all rules there.')
  return out
}

/** Of those who were given `may` above `at`, only whoever governs there has it at `at` too: the rule of a place that is private to its own people. */
export const onlyHere = (at: Place, may: readonly Held[] = ['*']): Rule => ({ at, may: sorted(may), ways: ['here', 'above'] })
/** Whoever comes in by themselves waits until somebody with `admit` lets them in: `unnamed` who wasn't given `read` by name, or `every` one. */
export const approvedFirst = (which: 'unnamed' | 'every'): Rule => ({ at: TOP, may: [ENTERS], ways: [...(which === 'every' ? [] : ['named'] as const), agree({ of: ['has:admit'], need: 1 })] })
