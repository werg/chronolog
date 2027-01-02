/**
 * What each statement of the authority takes: which word, where, and which act it is (docs/POWERS.md §2.3, §5), in one table that the fold asks
 * (`datalog-authority.ts`). And the rules that stand on the way to a place, as far as the fold itself goes by them. Whether an act passes says the
 * rights module alone.
 */
import { governsItself, PAGE, placeOfTarget, topicTarget, type Act, type Held, type Place, type RowId, type Rule, type RuleRow } from '@chronolog/authority'
import { AUTHORITY_DOMAIN, isTemplate, ROOT_TOPIC } from '@chronolog/canonical'
import { templateAbove } from './domain-records.js'
import type { AuthorityAssertion, AuthorityRegisters } from './datalog-authority.js'
import { PART_OF, type SettingName } from './authority-values.js'

// Places

const ROOT: Place = '/', ALL_BELOW = '/*'
/** The places from `/` down to `at`, with what is said of all that begins right below each (`games/*`) after it. */
export function wayTo(at: Place): readonly Place[] {
  if (at === ROOT) return [ROOT]
  const words = at.split(' '), names = words.length === 2 ? [] : words[0]!.split('/')
  return [...new Set([ROOT, ...names.flatMap((_, i) => [[...names.slice(0, i), '*'].join('/'), names.slice(0, i + 1).join('/')]), at])]
}
/** How far below `/` a place stands. Of two on one way the lower one has more. */
export const depthOf = (at: Place): number => wayTo(at).length - 1
/** Whether `at` is `place` or below it. */
export const isAtOrBelow = (at: Place, place: Place): boolean => wayTo(at).includes(place)
/** From `/` down, and then by id: the order of ballots and of the rules that an answer names. */
export const inPlaces = (rules: RuleRegisters['rules'], ids: Iterable<RowId>): readonly RowId[] =>
  [...new Set(ids)].map(id => ({ id, at: rules.get(id)?.at ?? ROOT })).map(r => ({ ...r, depth: depthOf(r.at) }))
    .sort((a, b) => a.depth - b.depth || (a.at === b.at ? 0 : a.at < b.at ? -1 : 1) || (a.id < b.id ? -1 : 1)).map(r => r.id)
/** The lowest place that is at or above all of these. */
export const lowestAbove = (places: readonly Place[]): Place => wayTo(places[0] ?? ROOT).findLast(at => places.every(place => isAtOrBelow(place, at))) ?? ROOT
/** What a place is called where a grant names it. Null: `<topic> keys <group>`, which no grant names. */
export function targetOf(at: Place): string | null {
  if (at === ROOT) return PAGE
  const words = at.split(' ')
  return words.length === 1 ? topicTarget(settingsAt(at)) : words.length === 2 ? words.join(':') : null
}
/** The place that a target is. All right below `/` is `*` as a place, and is set by the name that settings have for it. */
export const placeAt = (target: string): Place => (target === topicTarget(ALL_BELOW) ? '*' : placeOfTarget(target))
/** The place that a domain's settings are for. The rules are those of the whole log. */
export const placeOfDomain = (domain: string): Place => (domain === AUTHORITY_DOMAIN || domain === ROOT_TOPIC ? ROOT : domain === ALL_BELOW ? '*' : domain)
/** The name that settings have for a place. */
export const settingsAt = (place: Place): string => (place === '*' ? ALL_BELOW : place)
/** What is said at `at` or at the nearest place above it. */
export function nearest<T>(said: ReadonlyMap<Place, T>, at: Place): T | undefined {
  const place = said.size === 0 ? undefined : wayTo(at).findLast(p => said.has(p))
  return place === undefined ? undefined : said.get(place)
}

// Rules

export type RuleRegisters = Pick<AuthorityRegisters, 'rules' | 'ruleAt'>
export const rulesAt = ({ rules, ruleAt }: RuleRegisters, at: Place): readonly RuleRow[] => (ruleAt.get(at) ?? []).flatMap(id => rules.get(id) ?? [])
/** The rules on the way to `at`, from `/` down. */
export const rulesOnTheWay = (regs: RuleRegisters, at: Place): readonly RuleRow[] => (regs.rules.size === 0 ? [] : wayTo(at).flatMap(place => rulesAt(regs, place)))
/** The nearest place at or above `at` that governs itself. */
export const ownOf = (regs: RuleRegisters, at: Place): Place => rulesOnTheWay(regs, at).findLast(governsItself)?.at ?? ROOT
/** Whether a rule holds back `held`, from whoever: itself, the act that it is one name of, or as a word every one of them. */
const names = (rule: Rule, held: Held, word: boolean): boolean => rule.to === undefined && (rule.may.includes(held) || (/^(?:registry|words):/u.test(held) && rule.may.includes(held.slice(0, held.indexOf(':')))) || (word && rule.may.includes('*')))
/** The rule without any way that keeps everybody from doing `word` at `at`, or one of these acts. Null: whatever the word. */
export const sealedAt = (regs: RuleRegisters, word: string | null, at: Place, acts: readonly Held[] = []): RuleRow | undefined =>
  rulesOnTheWay(regs, at).find(rule => rule.ways.length === 0 && ((word !== null && names(rule, word, true)) || acts.some(act => names(rule, act, false))))

/** The one thing that those who stand by can do about a rule whose people can't decide any more: the same rule with them in it, more than two thirds. Null: nobody stands by. */
export function fallbackOf({ id, at, may, to, ways, fixed }: RuleRow): Extract<AuthorityAssertion, { readonly relation: 'rule' }> | null {
  if (!ways.some(way => typeof way === 'object' && way.agree.fallback !== undefined)) return null
  return {
    relation: 'rule', at, may, ...(to === undefined ? {} : { to }), ...(fixed === undefined ? {} : { fixed }), instead: id,
    ways: ways.map(way => {
      if (typeof way !== 'object' || way.agree.fallback === undefined) return way
      const { fallback, acts, waitMs } = way.agree
      return { agree: { of: fallback, need: { part: [2, 3], of: 'all' }, ...(acts === undefined ? {} : { acts }), ...(waitMs === undefined ? {} : { waitMs }) } }
    }),
  }
}

// What a statement takes

/** `word` on `target`, done under these names at once: whoever has the word may, or whom a rule about one of the acts lets, and every rule about one of them is asked. */
export interface Taken { readonly word: string; readonly target: string; readonly acts: readonly Held[] }
type Of<R extends AuthorityAssertion['relation']> = Extract<AuthorityAssertion, { readonly relation: R }>
/** A statement whose word doesn't follow from it alone has a sentence in place of a line: who judges it instead. */
type Line<R extends AuthorityAssertion['relation']> = ((a: Of<R>, regs: AuthorityRegisters) => readonly Taken[]) | string

const take = (word: string, target: string, ...acts: readonly (Act | `${'registry' | 'words'}:${string}`)[]): Taken => ({ word, target, acts })
const atPlace = (word: string, at: Place, ...acts: Parameters<typeof take>[2][]): readonly Taken[] => [take(word, targetOf(at) ?? PAGE, ...acts)]
/** What a grant calls the topic that began a domain. */
export const targetOfDomain = (domain: string): string => targetOf(placeOfDomain(domain))!

const GIVING = 'who gets what by it, the rights module judges (`gained`)'
const ONESELF = 'for oneself: the fold looks at who signs it'
export const TAKES: { readonly [R in AuthorityAssertion['relation']]: Line<R> } = {
  role: a => [take('govern', PAGE, 'words', `words:${a.name}`)],
  capability: a => [a.name, ...a.defaultRoles ?? []].map(name => take('govern', PAGE, 'words', `words:${name}`)),
  default_role: () => [take('govern', PAGE, 'words')],
  settings: (a, regs) => {
    // Where the name above says all of it, beginning a domain takes no more than making a topic there
    const parts = [...new Set(Object.entries(a).flatMap(([name, value]): SettingName[] => (value !== undefined && Object.hasOwn(PART_OF, name) ? [PART_OF[name]!] : [])))].sort()
    return parts.length === 0 && !isTemplate(a.topic) && regs.settings.has(templateAbove(a.topic)) ? [take('introduce', topicTarget(a.topic))] : [take('govern', targetOfDomain(a.topic), ...parts)]
  },
  bind: a => a.topics.map(topic => take('bind', topicTarget(topic))),
  rebind: a => (a.release === undefined ? a.topics.map(topic => take('bind', topicTarget(topic), 'rebind')) : a.topics.map(topic => take('write', topicTarget(topic)))),
  release: a => [take('bind', `branch:${a.branch}`, 'release')],
  unrelease: a => [take('bind', `branch:${a.branch}`, 'release')],
  route: () => [take('govern', PAGE, 'route')],
  issuers: () => [take('govern', PAGE, 'issuers')],
  hosts: () => [take('govern', PAGE, 'hosts')],
  history_retention: a => atPlace('govern', a.at, 'retention'),
  registry_entry: a => atPlace('govern', a.at, 'registry', `registry:${a.name}`),
  law_policy: a => atPlace('govern', a.at, 'laws'),
  // An id alone doesn't say which topic it is of, so the one that began the domain stands for all of them
  withdraw: a => [take('moderate', targetOfDomain(a.domain), 'withdraw')],
  hide: a => [take('moderate', targetOfDomain(a.domain), 'withdraw')],
  guardians: () => [take('govern', PAGE, 'guardians')],
  audience: (a, regs) => {
    const was = regs.audiences.get(a.name)?.target
    return [...new Set([...(was === undefined ? [] : [was]), ...(a.question === null ? [] : [a.question.target])])].map(target => take('govern', target))
  },
  source: a => (a.domain === undefined ? [take('govern', PAGE, 'sources')] : [take('bind', targetOfDomain(a.domain), 'sources')]),
  signers_ask: () => [take('govern', PAGE, 'signers')],
  signers_rule: () => [take('govern', PAGE, 'signers')],
  approve_join: () => [take('admit', PAGE)],
  decline_join: () => [take('admit', PAGE)],
  branch_policy: a => [take('bind', `branch:${a.branch}`)],

  rule: 'the rights module judges who may write it (`gained`)',
  end: 'the rights module judges who may end it (`gained`)',
  admit: GIVING, responsible: GIVING, revoke_device: GIVING, revoke_keyring: GIVING, grant: GIVING, revoke_grant: GIVING, group_member: GIVING, ban: GIVING,
  remove_person: GIVING, invite: GIVING, revoke_invite: GIVING, new_seat: GIVING,
  join: ONESELF, open_join: ONESELF, redeem: ONESELF, accept: ONESELF, wrap_key: ONESELF, display_name: ONESELF, seat_secret: ONESELF, stands: ONESELF, refresh: ONESELF,
  recovery_request: ONESELF, recovery_number: ONESELF, recover: ONESELF,
  present: 'of who votes now, for the period that comes',
  seated: 'another log says it, and the source here says what that counts',
  signers_say: 'of whoever the signers\' rule names',
  recovery_share: 'of a guardian', cancel_recovery: 'of a letter-in, the person it is about or the device that asked',
  member_wrap_key: 'of whoever let the key in',
  group_epoch: '`courier` on the group, where its keys are', group_pseudonyms: '`courier` on the group, where its keys are', circle: 'of who is in the circle',
  propose: 'of whoever was let in: what it proposes is judged by itself', voice: 'of whom its ballots name', carry_out: 'of whoever was let in: the ballots decide',
  withdraw_proposal: 'of its maker',
  law_commit: 'of a checker', law_show: 'of a checker, or a proof that anybody can show', law_convict: 'of enough checkers',
}
/** What `a` takes (`TAKES`), or null: that doesn't follow from it alone. */
export function takenBy(a: AuthorityAssertion, regs: AuthorityRegisters): readonly Taken[] | null {
  const line = TAKES[a.relation] as Line<AuthorityAssertion['relation']>
  return typeof line === 'string' ? null : (line)(a, regs)
}
