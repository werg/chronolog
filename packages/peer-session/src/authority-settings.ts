/**
 * How the rules change what a topic sets (docs/ONE_TREE.md, docs/SOVEREIGN_DOMAINS.md §1). `settings` holds what each topic says itself. What it
 * leaves out follows the nearest topic above, so one change can reach several domains, and each of them gets a new segment of what changed there.
 */
import type { Made } from '@chronolog/authority'
import { AUTHORITY_DOMAIN, isTemplate, ROOT_TOPIC } from '@chronolog/canonical'
import { keepsSetting } from './authority-acts.js'
import { orderProblem, orderingNow } from './authority-signers.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { AuthorityRegisters, SegmentMade } from './authority-registers.js'
import type { SettingName } from './authority-values.js'
import { equal, finalityFrom, fuelOf, guestsOf, isSettingsName, limitsTogetherProblem, rulesAgeOf, sameFinality, segmentAt, templateAbove, whoOrders, widerProblem, withSegment } from './domain-records.js'
import type { DomainRecord, TopicSettings } from './log-session-types.js'

export type SettingsAssertion = Extract<AuthorityAssertion, { readonly relation: 'settings' }>
export interface SettingsRefusal { readonly code: 'AUTHORITY_MALFORMED' | 'AUTHORITY_SEALED' | 'AUTHORITY_UNKNOWN_DOMAIN' | 'DOMAIN_NAME_TAKEN' | 'REGISTRY_NAME_UNLISTED' | 'SETTINGS_WIDER' | 'SIGNERS_BY_STEP' | 'SIGNERS_INVALID'; readonly reason: string }

type Before = readonly (readonly [string, DomainRecord])[]
const standing = (regs: AuthorityRegisters, topic: string): Before => regs.reachOf(topic).flatMap(name => { const record = regs.domains.get(name); return record === undefined ? [] : [[name, record] as const] })

/**
 * Bring each domain to what the settings come to, from `from` on, on the caller's own registers. `changed` names the domains that become final in
 * another way, `before` is what the settings of all that it can reach (`reachOf`) came to until now. `by`: what made it. Under a
 * sealed rule about such a part nothing changes: what follows nobody any more (`holdSettings`) is only reached by less above it, and that is refused.
 */
export function followSettings(regs: AuthorityRegisters, before: Before, from: number, by: SegmentMade): { readonly changed: readonly string[] } | SettingsRefusal {
  const changed: string[] = []
  for (const [domain, was] of before) {
    const record = regs.domains.get(domain)!, { privacy, uses, limits } = record
    const sealed = (name: SettingName): SettingsRefusal | null => (keepsSetting(regs, domain, name) ? { code: 'AUTHORITY_SEALED', reason: `${name} of ${domain} is sealed` } : null)
    let refused = limitsTogetherProblem(record) === null ? null : { code: 'AUTHORITY_MALFORMED' as const, reason: limitsTogetherProblem(record)! } as SettingsRefusal
    const finality = regs.domainFinality.get(domain)!, next = finalityFrom(record, regs.settings.get(domain)!, from, by)
    if (!sameFinality(finality.at(-1)!, next)) {
      refused ??= sealed('settings.order')
      regs.domainFinality.set(domain, withSegment(finality, next))
      changed.push(domain)
    }
    if (!equal(regs.domainPrivacy.get(domain)!.at(-1)!.privacy, privacy)) {
      refused ??= sealed('settings.readers')
      regs.domainPrivacy.set(domain, withSegment(regs.domainPrivacy.get(domain)!, { from, privacy }))
      regs.readersMs = from
    }
    if (!equal(regs.domainUses.get(domain)!.at(-1)!.uses, uses)) {
      refused ??= sealed('settings.allows')
      regs.domainUses.set(domain, withSegment(regs.domainUses.get(domain)!, { from, uses }))
      // The verifier in force from then on stays allowed
      const { verifier } = segmentAt(regs.domainFinality.get(domain), from)!.verifier
      if (!uses.includes(verifier)) refused ??= { code: 'REGISTRY_NAME_UNLISTED', reason: `${domain} does not list ${verifier}` }
    }
    if (!equal(was.limits, limits)) refused ??= sealed('settings.limits')
    if (refused !== null) return refused
  }
  return { changed }
}

/**
 * Whoever governs says something else for a topic: what it doesn't name stays as it was. Who orders changes by a step of the log's signers, and where a place
 * below `/` governs itself also by what that place decided: `decided` is the entry that says so, and null where the log's signers alone change that. `made`: how it came about.
 */
export function changeSettings(regs: AuthorityRegisters, { relation: _, topic, limits, rulesMs, ...given }: SettingsAssertion, from: number, decided: string | null, made: Made): { readonly changed: readonly string[] } | SettingsRefusal {
  const own = regs.settings.get(topic)!
  if (topic === AUTHORITY_DOMAIN && (limits !== undefined || rulesMs !== undefined || Object.keys(given).some(name => name !== 'order'))) return { code: 'AUTHORITY_MALFORMED', reason: 'the rules have an order and nothing else' }
  const last = regs.domainFinality.get(topic)?.at(-1), reorders = given.order !== undefined && last !== undefined && whoOrders(given.order) !== whoOrders(last.verifier)
  if (reorders && decided === null) return { code: 'SIGNERS_BY_STEP', reason: `who orders ${topic} changes by a step of the log's signers` }
  // Null takes a setting back: what stands above counts again
  const said = <T extends object>(before: T | undefined, now: object): T => Object.fromEntries(Object.entries({ ...before, ...now }).filter(([, v]) => v !== null && v !== undefined)) as T
  const next: TopicSettings = said<TopicSettings>(own, { ...given, ...(limits === undefined ? {} : { limits: said(own.limits, limits) }), ...(rulesMs === undefined ? {} : { rulesMs }) })
  if (topic !== AUTHORITY_DOMAIN && topic !== ROOT_TOPIC) {
    const named: TopicSettings = { ...(given.allows === undefined ? {} : { allows: given.allows }), ...(limits === undefined ? {} : { limits: said(undefined, limits) }) }
    const wider = widerProblem(named, regs.domains.above(topic))
    if (wider !== null) return { code: 'SETTINGS_WIDER', reason: `${topic}: ${wider}` }
  }
  const before = standing(regs, topic)
  const ordering = orderingNow(regs)
  regs.setSettings(topic, { ...next, made })
  const was = new Map(before.map(([domain]) => [domain, regs.domainFinality.get(domain)!])), by = decided === null ? { step: regs.signers.step } : { decided }
  const out = followSettings(regs, before, from, by)
  if ('code' in out) return out
  for (const domain of out.changed) {
    const segments = was.get(domain)!, now = regs.domainFinality.get(domain)!.at(-1)!
    if (whoOrders(segments.at(-1)!.verifier) === whoOrders(now.verifier)) continue
    // (a setting above that is taken back can change it here, too)
    if (decided === null) return { code: 'SIGNERS_BY_STEP', reason: `who orders ${domain} changes by a step of the log's signers` }
    const problem = orderProblem(regs, ordering, domain, segments, now)
    if (problem !== null) return { code: 'SIGNERS_INVALID', reason: problem }
  }
  return out
}

/**
 * The topic `topic` begins a domain, from `from` on and for good, with the settings it says itself; `by`: whoever began it, whose the topic of that
 * name is, and `made`: how. Or `topic` is a name like `game/*`, whose settings each domain that begins right below goes on from.
 */
export function beginDomain(regs: AuthorityRegisters, { relation: _, topic, limits, rulesMs, ...given }: SettingsAssertion, by: string, from: number, made: Made): { readonly changed: readonly string[] } | SettingsRefusal {
  const malformed = (reason: string): SettingsRefusal => ({ code: 'AUTHORITY_MALFORMED', reason: `${topic}: ${reason}` })
  if (!isSettingsName(topic)) return malformed('no topic can have this name')
  const { fuel = null, guests = null, proposals = null } = limits ?? {}
  const own: TopicSettings = { ...given, ...(limits === undefined ? {} : { limits: { ...(fuel === null ? {} : { fuel }), ...(guests === null ? {} : { guests }), ...(proposals === null ? {} : { proposals }) } }), ...(rulesMs == null ? {} : { rulesMs }) }
  const { order, readers } = { ...regs.settings.get(templateAbove(topic)), ...own }
  if (order === undefined && readers === undefined) return { code: 'AUTHORITY_UNKNOWN_DOMAIN', reason: `${topic} begins no domain: it sets an order or readers` }
  const taken = isTemplate(topic) ? undefined : regs.takenAt(topic)
  if (taken !== undefined) return { code: 'DOMAIN_NAME_TAKEN', reason: `${topic} can't begin a domain: there is a topic at ${taken} or below it, and its history would be in two` }
  const wider = widerProblem(own, regs.domains.above(topic))
  if (wider !== null) return { code: 'SETTINGS_WIDER', reason: `${topic}: ${wider}` }
  // Who may read the rules follows from the genesis, and whoever reads an open domain needs them
  if (readers === 'public' && !regs.began.open) return malformed('nobody but its members reads this log')
  // Domains that begin right below it later go by a pattern, and so do those that did already
  const before = standing(regs, topic).filter(([name]) => name !== topic)
  regs.setSettings(topic, { ...own, by, made })
  const record = regs.domains.get(topic)!, problem = limitsTogetherProblem(record)
  if (problem !== null) return malformed(problem)
  if (!record.uses.includes(record.finality.verifier)) return { code: 'REGISTRY_NAME_UNLISTED', reason: `${topic} does not list ${record.finality.verifier}` }
  regs.domainFinality.set(topic, [finalityFrom(record, own, from, { step: regs.signers.step })])
  regs.domainPrivacy.set(topic, [{ from, privacy: record.privacy }])
  regs.domainUses.set(topic, [{ from, uses: record.uses }])
  const out = followSettings(regs, before, from + 1, { step: regs.signers.step })
  const other = 'changed' in out ? out.changed.find(name => new Set(regs.domainFinality.get(name)!.slice(-2).map(s => whoOrders(s.verifier))).size > 1) : undefined
  return other !== undefined ? { code: 'SIGNERS_BY_STEP', reason: `who orders ${other} changes by a step of the log's signers` } : 'code' in out ? out : { changed: [topic, ...out.changed] }
}

/**
 * Before a part of a domain's settings is sealed, its topic says itself what holds there. So nothing above reaches it any more, and nobody can
 * keep the settings of a topic above as they are with a sealed rule below, but for limits and names that would become less than the sealed ones.
 */
export function holdSettings(regs: AuthorityRegisters, part: SettingName, domain: string, from: number, by: SegmentMade): void {
  const own = regs.settings.get(domain), record = regs.domains.get(domain)
  if (own === undefined || record === undefined || (domain === AUTHORITY_DOMAIN && part !== 'settings.order')) return
  const { finality, privacy, limits, uses } = record
  // One that nobody orders goes by rules of no age, and under this seal it never gets an order
  const rulesMs = rulesAgeOf({ verifier: finality, ...(record.rulesMs === undefined ? {} : { rulesMs: record.rulesMs }) }) ?? 1
  const holds: TopicSettings = part === 'settings.order' ? { order: finality, ...(domain === AUTHORITY_DOMAIN ? {} : { rulesMs }) }
    : part === 'settings.readers' ? { readers: privacy.content, authorTime: privacy.authorTime }
      : part === 'settings.limits' ? { limits: { ...own.limits, fuel: fuelOf(limits), guests: guestsOf(limits) } } : { allows: uses }
  const before = standing(regs, domain)
  regs.setSettings(domain, { ...own, ...holds })
  if (part === 'settings.order') regs.domainFinality.set(domain, regs.domainFinality.get(domain)!.map((s, i, all) => (i === all.length - 1 ? { ...s, ...(domain === AUTHORITY_DOMAIN ? {} : { rulesMs }), own: true } : s)))
  followSettings(regs, before, from, by)
}
