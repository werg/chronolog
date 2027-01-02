/**
 * When rights end by the clock, for whoever closes a domain. The date of an entry is its author's word, so somebody whose right has ended could still
 * write and date it before the end. A domain closed past the end takes no such entry any more, and a quiet page closes by itself for nothing else
 * (docs/AUTHORITY_MODEL.md §2.14). Everything here comes from the registers, so it is the same on every device.
 */
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { ANYONE, isSomebody, NEVER, NOT_HELD, PAGE, SIGNED_IN, subjectKind, targetKind, targetName, topicTarget } from '@chronolog/authority'
import { targetOf } from './authority-acts.js'
import { cohortsOf, cohortUntil, rightUntil, authorityStateOf } from './authority-rights.js'
import { entersNamed } from './authority-asked.js'
import { memberIndex, type AuthorityRegisters } from './authority-registers.js'
import type { AuthorityGenesis } from './authority-statements.js'

/** How long an end may wait for others, so that one vote closes past them all: as long can somebody still date back. */
export const END_WAIT_MS = 3_600_000

const ENDS = new WeakMap<AuthorityRegisters, Map<string, readonly number[]>>()

/**
 * The last moments at which somebody could still do something in `domain`, sorted. Somebody who may go on by another right or as another member of a
 * group has no end there, and neither has a sign-in: who signs in anew may do the same.
 */
export function endsIn(genesis: AuthorityGenesis, regs: AuthorityRegisters, domain: string): readonly number[] {
  const members = memberIndex(regs)
  if (members.ends.size === 0) return []
  let perDomain = ENDS.get(regs)
  if (perDomain === undefined) ENDS.set(regs, (perDomain = new Map<string, readonly number[]>()))
  const known = perDomain.get(domain)
  if (known !== undefined) return known

  const state = authorityStateOf(genesis, regs), whole = domain === AUTHORITY_DOMAIN
  // Of the authority all that any domain has: none is final past it
  const targets = new Set(whole ? [PAGE, ...regs.domainPrivacy.keys()].map(at => (at === PAGE ? PAGE : topicTarget(at))) : [topicTarget(domain)])
  // Where something is given, and where a rule may hold back what was given above it
  for (const target of [...[...regs.grants.values()].map(g => g.target), ...[...regs.ruleAt.keys()].flatMap(place => targetOf(place) ?? [])]) if (whole || (targetKind(target) === 'topic' && regs.domainOf(targetName(target)) === domain)) targets.add(target)
  // Whoever only reads writes nothing
  const caps = [...new Set([...regs.roleDefs.values()].flatMap(r => r.caps))].filter(cap => cap !== 'read')
  const asked = [...targets].flatMap(target => caps.map(cap => [cap, target] as const))

  // Whose right may end: who is in something until then, or in something that is, and what works for them
  const people = new Set<string>([ANYONE, SIGNED_IN])
  const add = (who: string): void => {
    if (people.has(who)) return
    people.add(who)
    for (const worker of members.workers.get(who)?.keys() ?? []) add(worker)
  }
  for (const [who, sets] of members.memberOf) if (isSomebody(who) && sets.some(([, until]) => until !== NEVER)) add(who)
  for (const set of members.leading.keys()) {
    if (!asked.some(([cap, target]) => { const until = cohortUntil(state, set, [cap], target); return until !== NEVER && until !== NOT_HELD })) continue
    // Nobody lists who is in an organization, or whose keyring it is
    if (subjectKind(set) !== 'group') add(set)
    else for (const who of members.members.get(set)?.keys() ?? []) if (isSomebody(who)) add(who)
  }

  const ends = new Set<number>(), seen = new Set<string>()
  for (const who of people) {
    // Everybody who is in the same sets has the same rights
    const alike = regs.worksFor.has(who) ? who : JSON.stringify(cohortsOf(state, who).filter(([set]) => set !== who || !isSomebody(who)))
    if (seen.has(alike)) continue
    seen.add(alike)
    for (const [cap, target] of asked) {
      const until = rightUntil(state, who, cap, target)
      if (until !== NEVER && until !== NOT_HELD) ends.add(until)
    }
  }
  const sorted = [...ends].sort((a, b) => a - b)
  perDomain.set(domain, sorted)
  return sorted
}

/**
 * The ends that `domain`, closed through `afterMs`, has yet to be closed past, each with when that is due. They wait for each other, so that one vote closes
 * past all that have passed since the first; a page where nobody comes in on a sign-in's word alone (not `entersNamed`) doesn't wait.
 */
export function openEnds(genesis: AuthorityGenesis, regs: AuthorityRegisters, domain: string, afterMs: number): readonly { readonly t: number; readonly knownMs: number }[] {
  const ends = endsIn(genesis, regs, domain).filter(end => end > afterMs), due = ends.length === 0 ? 0 : ends[0]! + (entersNamed(regs) ? END_WAIT_MS : 0)
  return ends.map(t => ({ t, knownMs: Math.max(t, due) }))
}
