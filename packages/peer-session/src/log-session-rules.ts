/**
 * The rules of a log (docs/POWERS.md §2.3, §5) as an app writes them, and what it should know beforehand. It judges nothing: which rules are asked about something, and
 * whether it passes, say the rights module (`authority-rights.ts`) and whoever counts (`authority-decides.ts`).
 */
import { agreesOf, decidingOf, ENTERS, fewest, governsItself, isSomebody, ruleProblem, sealed, type Enough, type Held, type Place, type RowId, type Rule, type RuleRow, type Way } from '@chronolog/authority'
import { PROGRAM_WORD } from '@chronolog/protocol'
import type { AuthorityAssertion } from './authority-statements.js'
import { InlineGroups, type SaidEnough, type SaidRule, type SaidWay } from './inline-groups.js'

const TOP: Place = '/'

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
  /** How soon anybody at all can change who governs there or what runs there. 0: at once; null: nobody can. */
  readonly shortestWaitMs: number | null
}

// What an app writes

const sorted = <T extends string>(of: readonly T[]): readonly T[] => [...new Set(of)].sort()
const SETS = ['acts', 'keys'] as const
/**
 * A way of a rule: enough of these people agree. `of`, `stop` and `fallback` are a name each, several people (`['acct:ann', 'acct:bob']`), or what fills a group (`{ signIn: true, org }`):
 * `app.rule` and `app.begin` make the group that a list stands for (`InlineGroups`).
 */
export function agree(enough: Enough): Way
export function agree(enough: SaidEnough): SaidWay
export function agree(enough: SaidEnough): SaidWay {
  return { agree: { ...enough, ...Object.fromEntries(SETS.flatMap(name => (enough[name] === undefined ? [] : [[name, sorted<string>(enough[name])]]))) } }
}

/** A rule that names everybody by one name, as the log holds it. `instead`: the one whose place it takes. `SaidRule` is what `app.rule` takes. */
export type RuleParams = Rule & { readonly instead?: RowId }
/** What writes a rule, and before that the groups that it names by who is in them: for a log that is only about to begin, or with the registers of one for its groups. The rule is the last. */
export function ruleStatements(rule: SaidRule, groups = new InlineGroups()): readonly AuthorityAssertion[] {
  const says = ruleStatement(groups.rule(rule))
  return [...groups.says, says]
}
/** The statement that writes a rule which names everybody by one name. Throws (`RULE_INVALID`) where it is none. */
export function ruleStatement({ instead, ...given }: RuleParams): Extract<AuthorityAssertion, { readonly relation: 'rule' }> {
  const { at, may, to, ways, fixed } = given, rule: Rule = { at, may: sorted(may), ...(to === undefined ? {} : { to }), ways: ways.map((way): Way => (typeof way === 'object' ? agree(way.agree) : way)), ...(fixed === undefined ? {} : { fixed }) }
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
  // A write is no proposal: nobody can be asked for it beforehand, so the log takes it and the program is what refuses it. What a program's own word lets somebody do is a write too, so
  // the others are asked as somebody is given that word
  const asksOnly = people.length > 0 && people.length === rule.ways.length, own = rule.may.filter(word => PROGRAM_WORD.test(word))
  if (asksOnly && rule.may.some(word => word === '*' || word === 'write' || word.startsWith('do:'))) out.push('The log takes writes all the same: a program has to refuse them where `tx.approved` is false.')
  if (asksOnly && (own.length > 0 || rule.may.includes('*'))) out.push(`The others are asked when somebody is given ${own.length > 0 ? own.join(' or ') : 'a word of a program'} there, and not each time it is used. Whoever has it now keeps it.`)
  if (there !== undefined) for (const enough of people) {
    const count = there.voters(enough), need = fewest(decidingOf(enough, there.signers), count)
    if (need > count) out.push(`As things are nobody can agree by it: it takes ${need}, and ${count === 0 ? 'nobody counts' : count === 1 ? 'one person counts' : `${count} count`} there.`)
  }
  if (!governsItself(rule) || rule.ways.length !== people.length || people.length === 0) return out
  if (people.every(({ of, need }) => need === 1 && isSomebody(of))) out.push('One person alone decides about all rules there.')
  return out
}

/** Of those who were given `may` above `at`, only whoever governs there has it at `at` too: the rule of a place that is private to its own people. */
export const onlyHere = (at: Place, may: readonly Held[] = ['*']): Rule => ({ at, may: sorted(may), ways: ['here', 'above'] })
/** Whoever comes in by themselves waits until somebody who was given `admit` lets them in: `unnamed` who wasn't given `read` by name, or `every` one. */
export const approvedFirst = (which: 'unnamed' | 'every'): Rule => ({ at: TOP, may: [ENTERS], ways: which === 'every' ? ['here'] : ['named', 'here'] })
