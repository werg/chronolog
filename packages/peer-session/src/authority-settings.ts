/**
 * How the rules change what a topic sets (docs/ONE_TREE.md, docs/SOVEREIGN_DOMAINS.md §1). `settings` holds what each topic says itself. What it
 * leaves out follows the nearest topic above, so one change can reach several domains, and each of them gets a new segment of what changed there.
 */
import { equalBytes, ROOT_TOPIC, type StepName } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import type { AuthorityAssertion, AuthorityRegisters, FinalitySegment } from './datalog-authority.js'
import { AUTHORITY_DOMAIN, type SettingName } from './authority-values.js'
import { domainsOf, fuelOf, guestsOf, limitsTogetherProblem, segmentAt, whoOrders, widerProblem, withSegment } from './domain-records.js'
import { isSequencePolicy } from './settled-sequence.js'
import type { DomainRecord, TopicSettings } from './log-session-types.js'

export type SettingsAssertion = Extract<AuthorityAssertion, { readonly relation: 'settings' }>
export interface SettingsRefusal { readonly code: 'AUTHORITY_MALFORMED' | 'AUTHORITY_SEALED' | 'AUTHORITY_UNKNOWN_DOMAIN' | 'REGISTRY_NAME_UNLISTED' | 'SETTINGS_WIDER' | 'SIGNERS_BY_STEP'; readonly reason: string }

const equal = (a: unknown, b: unknown): boolean => a === b || equalBytes(encodeKernelCbor(a ?? null), encodeKernelCbor(b ?? null))

/** What the settings come to now, for each domain. */
export const domainsNow = (regs: AuthorityRegisters): ReturnType<typeof domainsOf> => domainsOf({ settings: Object.fromEntries(regs.settings) })

/** The segment that a domain goes on with once it stands as the record says. `own`: what its topic says itself. */
export const finalityFrom = ({ finality, rulesMs }: DomainRecord, own: TopicSettings, from: number, { number, hash }: StepName): FinalitySegment =>
  ({ from, verifier: finality, step: { number, hash }, ...(rulesMs === undefined ? {} : { rulesMs }), ...(own.order === undefined ? {} : { own: true }) })
/** How old the rules can be that a domain goes by under this order. */
const rulesOf = ({ verifier: { policy }, rulesMs }: Pick<FinalitySegment, 'verifier' | 'rulesMs'>): number | undefined => rulesMs ?? (isSequencePolicy(policy) ? policy.windowMs : undefined)
export const sameFinality = (a: FinalitySegment, b: FinalitySegment): boolean => a.own === b.own && rulesOf(a) === rulesOf(b) && equal(a.verifier, b.verifier)

/**
 * Bring each domain to what the settings come to, from `from` on, on the caller's own registers. `changed` names the domains that become final in
 * another way. Under a seal nothing changes: what follows nobody any more (`holdSettings`) is only reached by less above it, and that is refused.
 */
export function followSettings(regs: AuthorityRegisters, from: number, step: StepName): { readonly changed: readonly string[] } | SettingsRefusal {
  const changed: string[] = []
  for (const record of domainsNow(regs).all) {
    const { domain, privacy, uses, limits } = record
    const sealed = (name: SettingName): SettingsRefusal | null => (regs.isSealed(name, domain) ? { code: 'AUTHORITY_SEALED', reason: `${name} of ${domain} is sealed` } : null)
    let refused = limitsTogetherProblem(record) === null ? null : { code: 'AUTHORITY_MALFORMED' as const, reason: limitsTogetherProblem(record)! } as SettingsRefusal
    const finality = regs.domainFinality.get(domain)!, next = finalityFrom(record, regs.settings.get(domain)!, from, step)
    if (!sameFinality(finality.at(-1)!, next)) {
      refused ??= sealed('settings.order')
      regs.domainFinality.set(domain, withSegment(finality, next))
      changed.push(domain)
    }
    if (!equal(regs.domainPrivacy.get(domain)!.at(-1)!.privacy, privacy)) {
      refused ??= sealed('settings.readers')
      regs.domainPrivacy.set(domain, withSegment(regs.domainPrivacy.get(domain)!, { from, privacy }))
    }
    if (!equal(regs.domainUses.get(domain)!.at(-1)!.uses, uses)) {
      refused ??= sealed('settings.allows')
      regs.domainUses.set(domain, withSegment(regs.domainUses.get(domain)!, { from, uses }))
      // The verifier in force from then on stays allowed
      const { verifier } = segmentAt(regs.domainFinality.get(domain), from)!.verifier
      if (!uses.includes(verifier)) refused ??= { code: 'REGISTRY_NAME_UNLISTED', reason: `${domain} does not list ${verifier}` }
    }
    if (!equal(regs.domainLimits.get(domain), limits)) {
      refused ??= sealed('settings.limits')
      regs.domainLimits.set(domain, limits)
    }
    if (refused !== null) return refused
  }
  return { changed }
}

/** Whoever governs says something else for a topic: what it doesn't name stays as it was. Who orders changes only by a step of the log's signers. */
export function changeSettings(regs: AuthorityRegisters, { relation: _, topic, limits, rulesMs, ...given }: SettingsAssertion, from: number): { readonly changed: readonly string[] } | SettingsRefusal {
  const own = regs.settings.get(topic)
  if (own === undefined) return { code: 'AUTHORITY_UNKNOWN_DOMAIN', reason: `${topic} begins no domain` }
  if (topic === AUTHORITY_DOMAIN && (limits !== undefined || rulesMs !== undefined || Object.keys(given).some(name => name !== 'order'))) return { code: 'AUTHORITY_MALFORMED', reason: 'the rules have an order and nothing else' }
  if (given.order !== undefined && whoOrders(given.order) !== whoOrders(regs.domainFinality.get(topic)!.at(-1)!.verifier)) return { code: 'SIGNERS_BY_STEP', reason: `who orders ${topic} changes by a step of the log's signers` }
  // Null takes a setting back: what stands above counts again
  const said = <T extends object>(before: T | undefined, now: object): T => Object.fromEntries(Object.entries({ ...before, ...now }).filter(([, v]) => v !== null && v !== undefined)) as T
  const next: TopicSettings = said<TopicSettings>(own, { ...given, ...(limits === undefined ? {} : { limits: said(own.limits, limits) }), ...(rulesMs === undefined ? {} : { rulesMs }) })
  if (topic !== AUTHORITY_DOMAIN && topic !== ROOT_TOPIC) {
    const named: TopicSettings = { ...(given.allows === undefined ? {} : { allows: given.allows }), ...(limits === undefined ? {} : { limits: said(undefined, limits) }) }
    const wider = widerProblem(named, domainsNow(regs).above(topic))
    if (wider !== null) return { code: 'SETTINGS_WIDER', reason: `${topic}: ${wider}` }
  }
  regs.settings.set(topic, next)
  return followSettings(regs, from, regs.signers.step)
}

/**
 * Before a part of a domain's settings is sealed, its topic says itself what holds there. So nothing above reaches it any more, and nobody can
 * keep the settings of a topic above as they are with a seal below, but for limits and names that would become less than the sealed ones.
 */
export function holdSettings(regs: AuthorityRegisters, part: SettingName, domain: string, from: number): void {
  const own = regs.settings.get(domain), record = domainsNow(regs).get(domain)
  if (own === undefined || record === undefined || (domain === AUTHORITY_DOMAIN && part !== 'settings.order')) return
  const { finality, privacy, limits, uses } = record
  // One that nobody orders goes by rules of no age, and under this seal it never gets an order
  const rulesMs = rulesOf({ verifier: finality, ...(record.rulesMs === undefined ? {} : { rulesMs: record.rulesMs }) }) ?? 1
  const holds: TopicSettings = part === 'settings.order' ? { order: finality, ...(domain === AUTHORITY_DOMAIN ? {} : { rulesMs }) }
    : part === 'settings.readers' ? { readers: privacy.content, authorTime: privacy.authorTime }
      : part === 'settings.limits' ? { limits: { fuel: fuelOf(limits), guests: guestsOf(limits) } } : { allows: uses }
  regs.settings.set(domain, { ...own, ...holds })
  if (part === 'settings.order') regs.domainFinality.set(domain, regs.domainFinality.get(domain)!.map((s, i, all) => (i === all.length - 1 ? { ...s, ...(domain === AUTHORITY_DOMAIN ? {} : { rulesMs }), own: true } : s)))
  followSettings(regs, from, regs.signers.step)
}
