import { accountSubject, agreesOf, decidingOf, ENTERS, fewest, type Enough, type RuleRow } from '@chronolog/authority'
import { principalOf, type PrincipalId } from '@chronolog/canonical'
import { authorityStateOf, rulesAsked, type AuthorityState } from './authority-rights.js'
import { isUse } from './authority-rows.js'
import { deviceSubjectOf } from './authority-values.js'
import { speaksFor, votersOf } from './authority-voters.js'
import { entersNamed, oldestFirst, type ProposalRegister } from './datalog-authority.js'

/** What a device waiting for approval needs, where it takes the agreement of those whom a rule names (`approvalByProposal`). */
export interface ApprovalByProposal {
  readonly code: 'APPROVAL_BY_PROPOSAL'
  /** The waiting device, and the account it signed in as; null: it shows a seat in another log. */
  readonly principalHex: PrincipalId
  readonly accountId: string | null
  /** The open proposal to let it in, once somebody made one. */
  readonly proposalId: string | null
  /** How many said yes, have to, and are missing, by the rule that lacks most. */
  readonly endorsements: number
  /** Null: the voices stand in a domain of their own. */
  readonly threshold: number | null
  readonly missing: number | null
}
type Lacks = Pick<ApprovalByProposal, 'endorsements' | 'threshold' | 'missing'>
/** Whether whoever asks is told what this rule still lacks. */
type Hears = (rule: RuleRow, lacks?: Lacks) => boolean
/** Who somebody would be that waits, by the names that the log would have for them. */
interface Comes { readonly state: AuthorityState; readonly as: readonly string[] }
const ELSEWHERE: Lacks = { endorsements: 0, threshold: null, missing: null }
const more = (a: Lacks, b: Lacks): Lacks => ((b.missing ?? Infinity) > (a.missing ?? Infinity) ? b : a)
const fewer = (a: Lacks, b: Lacks): Lacks => ((b.missing ?? Infinity) < (a.missing ?? Infinity) ? b : a)

/**
 * Whether a waiting device comes in only by the agreement of several, and how far that is; null when somebody who may admit can do it alone, or nobody waits. It is so where a
 * rule asks several about whoever comes in, and where its person is one of those whom a rule counts and no sign-in's word is taken: a voice is that rule's to give.
 */
export function approvalByProposal(state: AuthorityState, keyOrId: string, viewer?: PrincipalId): ApprovalByProposal | null {
  const { regs } = state, principalHex = principalOf(keyOrId), request = regs.joinRequests.get(principalHex)
  if (request?.accountId === undefined && request?.signIn === undefined) return null
  const lacks = (enough: Enough, people: number, yes: number): Lacks => {
    if (enough.votes !== undefined) return ELSEWHERE
    const threshold = fewest(decidingOf(enough, regs.signers.need ?? 1), people)
    return { endorsements: yes, threshold, missing: Math.max(0, threshold - yes) }
  }
  const pending = oldestFirst(regs.proposals, p => p.proposedAtMs).find(([, p]) => p.assertions.some(a => a.relation === 'approve_join' && principalOf(a.principalHex) === principalHex))
  // Somebody else is told only what still lacks and what they have a say in
  const hears: Hears = (rule, lacks) => viewer === undefined || viewer === principalHex ||
    (lacks?.missing !== 0 && agreesOf(rule).some(enough => speaksFor(state, rule, enough, viewer, pending?.[1].assertions ?? [], regs.timeMs) !== null))
  // Once it is in, its person counts by each rule that means them, or it has what the keys that they lost had
  const comes = (): Comes => {
    if (request.accountId === undefined) return { state, as: request.signIn!.lost.map(deviceSubjectOf) }
    const then = regs.clone()
    then.devices.add(principalHex)
    then.accounts.set(principalHex, request.accountId)
    return { state: authorityStateOf(state.genesis, then), as: [accountSubject(request.accountId)] }
  }
  const needs = pending === undefined ? [...regs.rules.values()].flatMap(rule => asked(state, rule, comes, lacks, hears)) : ballots(state, pending[1], lacks, hears)
  if (needs.length === 0) return null
  return { code: 'APPROVAL_BY_PROPOSAL', principalHex, accountId: request.accountId ?? null, proposalId: pending?.[0] ?? null, ...needs.reduce(more) }
}

/** What a rule will ask for somebody who waits, before anybody proposed it: nothing where one who governs is let through. */
function asked(state: AuthorityState, rule: RuleRow, comes: () => Comes, lacks: (enough: Enough, people: number, yes: number) => Lacks, hears: Hears): readonly Lacks[] {
  const { regs } = state, ways = agreesOf(rule).filter(({ together }) => together !== true)
  if (rule.to !== undefined || ways.length === 0 || rule.ways.includes('here') || rule.ways.includes('above') || !hears(rule)) return []
  // Where one of whoever may admit is enough, letting somebody in is that agreement
  if (ways.some(enough => isUse(enough) && enough.of.includes('has:admit'))) return []
  const need = ways.map(enough => lacks(enough, votersOf(state, rule, enough, regs.timeMs).length, 0)).reduce(fewer)
  const counts = (): boolean => {
    if (entersNamed(regs)) return false
    const { state: then, as } = comes()
    return ways.some(enough => votersOf(then, rule, enough, regs.timeMs).some(who => as.includes(who)))
  }
  // Whoever lets them in uses `admit`
  const holds = [ENTERS, 'admit'].some(held => rulesAsked(state, held, '/').some(({ id }) => id === rule.id))
  return (holds && (need.missing ?? Infinity) > 1) || counts() ? [need] : []
}
/** What is missing in each ballot of a proposal that hasn't passed, by the way that lacks least. */
function ballots({ regs }: AuthorityState, p: ProposalRegister, lacks: (enough: Enough, people: number, yes: number) => Lacks, hears: Hears): readonly Lacks[] {
  return p.ballots.flatMap(({ rule: id, rolls }) => {
    const rule = regs.rules.get(id)
    const open = rule === undefined ? [] : agreesOf(rule).flatMap((enough, way) => {
      const roll = rolls[way] ?? 0
      if (typeof roll === 'number') return roll > 0 ? [ELSEWHERE] : []
      return roll.length > 0 ? [lacks(enough, roll.length, roll.filter(who => Object.hasOwn(p.voices, who) && p.voices[who]!.says === 'yes').length)] : []
    })
    const need = open.length === 0 ? undefined : open.reduce(fewer)
    return need !== undefined && hears(rule!, need) ? [need] : []
  })
}
