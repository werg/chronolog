/**
 * All of a log's authority that can reach the outcome of an entry of a domain (`domainRules`): what runs there, who orders it and by which rules, and whoever
 * can change any of that, at its place and at every place above it. A test asks it about everything that an entry can do: what differs there without any rule
 * having been met got around whoever decides.
 */
import {
  agreesOf, fromOf, governsItself, isWithinName, PAGE_WORDS, placeOfName, roleOf, SIGNED_IN, SIGNERS, wayTo, type Place, type Power, type PowerRow, type RuleRow, type SignerList,
} from '@chronolog/authority'
import { inPlaces, nearest, placeOfDomain, rulesAt } from './authority-acts.js'
import { lawPolicyAt, type AuthorityRegisters, type BindRegister } from './authority-registers.js'
import { registryAt } from './authority-names.js'
import type { HistoryRetention } from './authority-statements.js'
import { fuelOf } from './domain-records.js'
import type { LawPolicy } from './laws.js'
import type { DomainPrivacy, VerifierBinding } from './log-session-types.js'

/** The words with which somebody can change the rules, sign for what is final, or say whose a key is. */
const SAY = ['anchor', 'bind', 'govern', 'seal', 'vouch'] as const
/** Somebody with a say over the rules: a device, an account, or whoever another service names (`org:`, `@anyone`). */
interface Governor {
  readonly subject: string
  /** The words of `SAY` that they have there; none for whom a rule counts (`voter`). */
  readonly words: readonly string[]
  readonly voter?: true
  readonly at: Place
  readonly until?: number
  /** What goes along with it: the laws that it is bound to, whether it governs nothing that stays, whether it can be handed on, and whose it is where it is lent. */
  readonly with?: Pick<Power, 'laws' | 'tied' | 'lends' | 'endsWithPerson'> & { readonly from?: string; readonly lender?: string }
  /** For `@signed-in` on the page: the accounts it is not for, as the page names them (docs/AUTHORITY_MODEL.md §2.5). */
  readonly except?: readonly string[]
}

/** All of the authority that can reach the outcome of an entry of `domain`. A ledger is judged by this and by nothing else of it. */
export interface DomainRules {
  readonly programs: readonly BindRegister[]
  readonly finality: { readonly verifier: VerifierBinding; readonly rulesMs: number | undefined } | undefined
  /** Whose signatures close it, by the log's steps (`signers.ts`). */
  readonly closers: SignerList | undefined
  readonly privacy: DomainPrivacy | undefined
  readonly uses: readonly string[]
  /** Most fuel one fact may spend. */
  readonly fuel: number
  /** What the names in `uses` stand for where the domain lies. */
  readonly registry: readonly (readonly [string, unknown])[]
  readonly retention: HistoryRetention | undefined
  /** How anything must be done at the domain, at its topics and at every place above them. */
  readonly rules: readonly RuleRow[]
  /** How many of the log's signers it takes, where one of these rules counts them. */
  readonly signersNeed: number | null
  readonly lawPolicy: LawPolicy | null
  readonly guardians: AuthorityRegisters['guardians']
  readonly governors: readonly Governor[]
  /** Governors who are banned: they keep their place and cannot use it. */
  readonly silenced: readonly string[]
  /** The other logs that say who is in a group with a say, and by which rule. */
  readonly sources: readonly (readonly [string, unknown])[]
  /** The other logs whose rows its programs get. */
  readonly goesBy: readonly (readonly [string, unknown])[]
}

const byName = <T>(entries: Iterable<readonly [string, T]>): (readonly [string, T])[] => [...entries].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
const least = (a?: number, b?: number): number | undefined => (a === undefined ? b : b === undefined ? a : Math.min(a, b))

/** The words of a power that give a say: none of a narrowed one. */
function sayOf(regs: AuthorityRegisters, { may, except = [], only }: PowerRow): readonly string[] {
  if (only !== undefined) return []
  const words = new Set(may.flatMap(word => { const role = roleOf(word); return role === null ? [word] : regs.words.get(role)?.may ?? [] }))
  return SAY.filter(word => words.has(word) || (words.has('*') && !PAGE_WORDS.has(word) && !except.includes(word)))
}

/** Who has a say at one of `places`: groups taken apart, each with the time after which it ends. */
function governorsOf(regs: AuthorityRegisters, places: ReadonlySet<Place>, rules: readonly RuleRow[]): Governor[] {
  const out = new Map<string, Governor>()
  const take = (g: Governor, seen: ReadonlySet<string> = new Set()): void => {
    if (!g.subject.startsWith('grp:')) { out.set(JSON.stringify([g.subject, g.words, g.voter ?? false, g.at, g.until ?? null, g.with ?? null]), g); return }
    if (seen.has(g.subject)) return
    for (const m of regs.groupMembers.values()) if (m.group === g.subject) {
      const until = least(g.until, m.until)
      take({ ...g, subject: m.member, ...(until !== undefined ? { until } : {}) }, new Set([...seen, g.subject]))
    }
  }
  for (const p of regs.powers.values()) {
    const words = places.has(p.at) ? sayOf(regs, p) : [], { laws, tied, lends, endsWithPerson, from, lender } = p
    const along = Object.fromEntries(Object.entries({ laws, tied, lends, endsWithPerson, from, lender }).filter(([, v]) => v !== undefined)) as NonNullable<Governor['with']>
    if (words.length > 0) take({ subject: p.who, words, at: p.at, ...(p.until !== undefined ? { until: p.until } : {}), ...(Object.keys(along).length > 0 ? { with: along } : {}) })
  }
  // Whom a rule counts has a say through that alone. Whoever it means by a word of theirs has that from a power
  for (const rule of rules) if (governsItself(rule) || SAY.some(word => rule.may.includes(word))) {
    for (const who of agreesOf(rule).flatMap(({ of, fallback = [] }) => [...of, ...fallback])) {
      if (who === SIGNERS) for (const id of Object.keys(regs.signers.devices)) take({ subject: `pid:${id}`, words: [], voter: true, at: rule.at })
      else if (!who.startsWith('has:')) take({ subject: who, words: [], voter: true, at: rule.at })
    }
  }
  const governors = [...out].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, g]) => g)
  if (!governors.some(everybodys)) return governors
  const except = [...new Set([...regs.powers.values()].filter(({ who, at }) => at === '/' && who.startsWith('acct:')).map(({ who }) => who))].sort()
  return governors.map(g => (everybodys(g) ? { ...g, except } : g))
}

/** A say that everybody signed in has through the page, but for those whom the page names. */
const everybodys = (g: Governor): boolean => g.subject === SIGNED_IN && g.at === '/'
/** Whether `account` has a say: its own, or everybody's. */
const hasSay = (governors: readonly Governor[], account: string): boolean =>
  governors.some(g => g.subject === `acct:${account}` || (g.subject === SIGNED_IN && g.except?.includes(`acct:${account}`) !== true))

export function domainRules(regs: AuthorityRegisters, domain: string): DomainRules {
  const programs = [...regs.bindings.values()].filter(b => b.domain === domain).sort((a, b) => (a.topics[0]! < b.topics[0]! ? -1 : 1))
  const at = placeOfDomain(domain), topics = programs.flatMap(b => b.topics), places = new Set([at, ...topics.map(placeOfName)].flatMap(wayTo))
  // What is said of one topic that a name like `account/*` binds is said of this domain, too
  for (const place of [...regs.ruleAt.keys(), ...[...regs.powers.values()].map(({ at: place }) => place)]) if (topics.some(name => isWithinName(place, name))) places.add(place)
  const rules = inPlaces(regs.rules, [...places].flatMap(place => rulesAt(regs, place)).map(({ id }) => id)).map(id => regs.rules.get(id)!)
  const uses = regs.domainUses.get(domain)?.at(-1)?.uses ?? []
  const governors = governorsOf(regs, places, rules), finality = regs.domainFinality.get(domain)?.at(-1)
  return {
    programs,
    finality: finality && { verifier: finality.verifier, rulesMs: finality.rulesMs },
    closers: regs.signerLists.get(`closings:${domain}`) ?? regs.signerLists.get('closings'),
    privacy: regs.domainPrivacy.get(domain)?.at(-1)?.privacy,
    uses,
    fuel: fuelOf(regs.domains.get(domain)?.limits),
    registry: uses.flatMap(name => { const entry = registryAt(regs, name, Infinity, at); return entry === undefined ? [] : [[name, { ref: entry.ref, profile: entry.profile }] as const] }),
    retention: nearest(regs.historyRetention, at),
    rules,
    signersNeed: rules.some(rule => agreesOf(rule).some(({ need }) => need === 'signers')) ? regs.signers.need : null,
    lawPolicy: lawPolicyAt(regs, at),
    guardians: regs.guardians,
    governors,
    silenced: [...new Set([...governors.map(g => g.subject).filter(s => regs.banned.has(s)),
      ...[...regs.banned].filter(b => b.startsWith('acct:') && hasSay(governors, b.slice(5)))])].sort(),
    sources: byName([...regs.sources].filter(([name]) => governors.some(g => fromOf(g.subject)?.source === name)).map(([name, s]) => [name, (s.record as { readonly rule: unknown }).rule] as const)),
    goesBy: byName([...regs.domainSources].filter(([key]) => key.slice(key.indexOf('/') + 1) === domain)),
  }
}

export const same = (a: unknown, b: unknown): boolean => {
  if (a === b) return true
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  const [x, y] = [a as Record<string, unknown>, b as Record<string, unknown>]
  const keys = new Set([...Object.keys(x), ...Object.keys(y)])
  for (const k of keys) if (!same(x[k], y[k])) return false
  return true
}
