/**
 * When rights end by the clock, for whoever closes a domain. The date of an entry is its author's word, so somebody whose right has ended could still
 * write and date it before the end. A domain closed past the end takes no such entry any more, and a quiet page closes by itself for nothing else
 * (docs/AUTHORITY_MODEL.md §2.14). Everything here comes from the registers, so it is the same on every device.
 */
import { ANYONE, cohortsOf, cohortUntil, domainOf, domainTarget, isSomebody, NEVER, NOT_HELD, PAGE, rightUntil, SIGNED_IN, subjectKind } from '@chronolog/authority'
import { authorityStateOf, memberIndex, type AuthorityGenesis, type AuthorityRegisters } from './datalog-authority.js'
import { AUTHORITY_DOMAIN } from './authority-values.js'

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
  const targets = new Set([whole ? PAGE : domainTarget(domain)])
  for (const { target } of regs.grants.values()) if (whole || domainOf(state, target) === domain) targets.add(target)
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

/** When a domain closed through `afterMs` has to close because of ends, or null. A page that lets nobody in unseen doesn't wait for others. */
export function nextEnd(genesis: AuthorityGenesis, regs: AuthorityRegisters, domain: string, afterMs: number): number | null {
  const first = endsIn(genesis, regs, domain).find(end => end > afterMs)
  return first === undefined ? null : first + (regs.approvalScope === 'every' ? 1 : END_WAIT_MS)
}

/** The ends that `domain`, closed through `afterMs`, has to be closed past at `nowMs`: all that have passed, once the first of them has waited long enough. */
export function rightEnds(genesis: AuthorityGenesis, regs: AuthorityRegisters, domain: string, afterMs: number, nowMs: number): readonly number[] {
  const due = nextEnd(genesis, regs, domain, afterMs)
  return due === null || nowMs < due ? [] : endsIn(genesis, regs, domain).filter(end => end > afterMs && end < nowMs)
}
