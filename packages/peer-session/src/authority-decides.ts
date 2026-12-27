/**
 * How a log decides where that takes more than so many voices (docs/AUTHORITY_MODEL.md §2.9): changes that wait, voices that stand in a
 * domain of their own, those who stand by, and that nothing gets around whoever decides. With it comes what changes the settings of topics
 * (`authority-settings.ts`). Few pages have any of it, so it loads with the first such rule or setting
 * (`AuthorityCheck.decides`). The counting itself is `decide` of `@chronolog/authority`.
 */
import { can, closesMs, fewest, MAX_VOICES, readRules, type DecidingRules } from '@chronolog/authority'
import { bytesToHex, equalBytes, hexToBytes, sameStep, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { encodeKernelCbor, type LogEntry, type ShownRows } from '@chronolog/kernel'
import { changedRules, rowsOf, domainRules, same } from './authority-changes.js'
import { registerRowChanges, registerRowPath, type RegisterRow } from './authority-index.js'
import { kindsOf } from './authority-values.js'
import type { AuthorityCheck } from './authority-sources.js'
import { AUTHORITY_DOMAIN } from './authority-values.js'
import { VOTES_TOPICS } from './votes-binding.js'
import {
  approverKey, authorityStateOf, deviceSubjectOf, electorate, MAX_PROPOSAL_TTL_MS, quorumApproverAccounts, quorumApproves, TOO_MANY, tryProposal,
  type AuthorityAssertion, type AuthorityGenesis, type AuthorityRegisters, type AuthorityRejected, type PassedChange, type ProposalRegister, type QuorumConfig,
} from './datalog-authority.js'

export { beginDomain, changeSettings, holdSettings } from './authority-settings.js'

type Refusal = Pick<AuthorityRejected, 'code' | 'reason'>
const refuse = (code: AuthorityRejected['code'], reason: string): Refusal => ({ code, reason })

// Those who stand by

/** More than two thirds of them. */
export const FALLBACK_RULE: DecidingRules = { need: [2, 3] }
/** The one thing they can do: decide in the place of the approvers, by the standard rule. What takes a proposal and how long it waits stay. */
export const fallbackQuorum = ({ gated, noticeMs, fallback }: QuorumConfig): QuorumConfig => ({ gated, approvers: fallback!, need: [2, 3], ...(noticeMs === undefined ? {} : { noticeMs }) })
export const isFallback = (quorum: QuorumConfig, assertions: readonly { readonly relation: string }[]): boolean =>
  quorum.fallback !== undefined && same(assertions, [{ relation: 'quorum', quorum: fallbackQuorum(quorum) }])

/** Whether no voice on it counts any more. */
export function closed(rules: DecidingRules, p: ProposalRegister, nowMs: number): boolean {
  const closes = p.fallback === true ? null : closesMs(rules, p.assertions.flatMap(kindsOf), p.proposedAtMs)
  return closes !== null && nowMs >= closes
}

// Changes that wait

/** The registers that say how the log is changed, and what its programs are. Where one of them is another than when a change passed, that is judged anew. */
const RULES: ReadonlySet<string> = new Set([
  'bindings', 'settings', 'domainFinality', 'domainPrivacy', 'domainUses', 'registry', 'authorityRules', 'historyRetention', 'approval', 'seals', 'cuts', 'grants', 'groupMembers', 'roleDefs', 'guardians', 'issuers',
  'sources', 'domainSources', 'quorum', 'banned', 'invites', 'capabilities', 'defaultRole', 'admissionMode', 'approvalScope',
])

/** What stands in `before` where `after` is different, in one digest, with the rule by which it was decided. */
function basisOf(before: AuthorityRegisters, after: AuthorityRegisters): string {
  // From the later state to the earlier one: so each row has the earlier value
  const rows = registerRowChanges(after, before).filter((row: RegisterRow) => RULES.has(row.field)).map(row => [registerRowPath(row), row.value ?? null] as const).sort(([a], [b]) => (a < b ? -1 : 1))
  return bytesToHex(sha256Sync(encodeKernelCbor([before.quorum, rows])))
}

/** The rules that differ from `before` to `after`, of every domain. */
function changedIn(before: AuthorityRegisters, after: AuthorityRegisters, author: PrincipalId, byQuorum: boolean): readonly string[] {
  const out = new Set([...before.domainFinality.keys()].flatMap(domain => changedRules(before, after, domain, author, byQuorum)))
  // The authority's own domain is a rule for all others
  const [was, is] = [domainRules(before, AUTHORITY_DOMAIN), domainRules(after, AUTHORITY_DOMAIN)]
  for (const k of ['finality', 'privacy', 'uses'] as const) if (!same(was[k], is[k])) out.add(k)
  return [...out].sort()
}

type Asking = Pick<LogEntry, 'by' | 'along'>
/** What a proposal that has just passed waits for; null: for nothing. A refusal where it could not be carried out now. */
export function waits(genesis: AuthorityGenesis, regs: AuthorityRegisters, id: string, entry: Asking, nowMs: number, check: AuthorityCheck): PassedChange | Refusal | null {
  const { noticeMs = 0, votes } = regs.quorum!, p = regs.proposals.get(id)!
  // Whoever decides can stop a change at any time
  if (p.assertions.every(a => a.relation === 'withdraw_proposal')) return null
  const made = tryProposal(genesis, regs, id, entry, nowMs, check)
  if (!made.ok) return made
  // Whoever stands by waits as long as the longest vote takes, and then the notice: so the approvers can always stop them
  const waitMs = p.fallback === true ? noticeMs + MAX_PROPOSAL_TTL_MS : votes !== undefined || changedIn(regs, made.registers, p.proposer, true).length > 0 ? noticeMs : 0
  return waitMs === 0 ? null : { atMs: nowMs, dueMs: nowMs + waitMs, basis: basisOf(regs, made.registers) }
}

/** What stands now where a proposal that waits changes something (`PassedChange.basis`), or why it can't be carried out now. */
export function basisNow(genesis: AuthorityGenesis, regs: AuthorityRegisters, id: string, entry: Asking, nowMs: number, check: AuthorityCheck): string | AuthorityRejected {
  const made = tryProposal(genesis, regs, id, entry, nowMs, check)
  return made.ok ? basisOf(regs, made.registers) : made
}

// Voices in a domain of their own

/** The topic of a vote (`ProposalRegister.vote`), and where its state says what came of it: `passed` or `refused`, once and for good. */
export const decisionTopic = (vote: string): string => `decision/${vote}`
/** What the program of all votes is bound to. */
const [DECISIONS, VOICES] = VOTES_TOPICS
export const outcomePath = (vote: string): readonly string[] => ['topic', decisionTopic(vote), 'outcome']

/**
 * What an entry shows of the outcome of a vote: the row, under a root of the votes' domain that the log's signers signed. `passed: false`: it
 * was refused, or it says something else than before, and then neither counts.
 */
export function readOutcome(logId: string, regs: AuthorityRegisters, id: string, shown: readonly ShownRows[], nowMs: number, check: AuthorityCheck): Refusal | { readonly passed: boolean; readonly root: string; readonly throughMs: number } {
  const p = regs.proposals.get(id)!, domain = regs.quorum?.votes, [part, ...more] = shown
  if (p.vote === undefined || domain === undefined) return refuse('AUTHORITY_MALFORMED', 'the voices on it stand in the authority')
  if (part === undefined || more.length > 0 || !Array.isArray(part.of) || !equalBytes(part.of[0] as Uint8Array, hexToBytes(logId)) || part.of[1] !== domain) return refuse('AUTHORITY_MALFORMED', `an outcome is a row of ${domain} in this log`)
  const taken = check.take(part, undefined, nowMs)
  if ('refused' in taken) return refuse('AUTHORITY_SOURCE', `${domain}: ${taken.refused}`)
  const { by, rows: [row, ...others] } = taken.given
  if (row === undefined || others.length > 0 || taken.takes.length > 0 || !same(row.path, outcomePath(p.vote))) return refuse('AUTHORITY_MALFORMED', 'it shows the row of the outcome and nothing else')
  // Whoever signed before the last step may be the one it put out
  if (by === null || !sameStep(by.step, regs.signers.step)) return refuse('AUTHORITY_SOURCE', `${domain}: who signs has changed since this root`)
  const says = row.found === 'value' && (row.value === 'passed' || row.value === 'refused') ? row.value : row.found === false ? null : undefined
  if (says === undefined) return refuse('AUTHORITY_MALFORMED', 'an outcome is `passed` or `refused`')
  const said = { passed: says === 'passed' && p.passed === undefined, root: bytesToHex(taken.given.root), throughMs: by.throughMs }
  if (p.passed === undefined) return says === null ? refuse('AUTHORITY_PROPOSAL_WAITS', 'it is not decided yet') : said
  // It passed under one root. Under another it did not, though that has as much or more
  if (says === 'refused' || (says === null && by.throughMs >= p.passed.throughMs!)) return said
  return refuse('AUTHORITY_PROPOSAL_WAITS', 'nothing new: it has passed, and waits')
}

/** A program of votes that counts by the standard rule has its settings as `rules` in its config, as `chronolog/votes` does. Undefined: this one has rules of its own. */
function votesRules(regs: AuthorityRegisters): DecidingRules | null | undefined {
  const config = regs.bindingOf(DECISIONS)?.config
  return config !== null && typeof config === 'object' && !Array.isArray(config) && 'rules' in config ? readRules(config['rules']) : undefined
}

function votesProblem(genesis: AuthorityGenesis, regs: AuthorityRegisters, votes: string, approvers: ReadonlySet<string>): string | null {
  const bound = regs.bindingOf(DECISIONS), state = authorityStateOf(genesis, regs), vote = '0'.repeat(64)
  // The standard program has the voices in topics beside its own; one's own may take them in the topic of the decision
  const places = [`${decisionTopic(vote)}/0`, decisionTopic(vote)]
  if (votes === AUTHORITY_DOMAIN || !regs.domainFinality.has(votes)) return `there is no domain ${votes} for voices`
  if (bound?.domain !== votes) return `no program in ${votes} counts the voices: bind one to ${DECISIONS}`
  // Each vote has topics of its own, which its commands make
  const makes = (bound.config as { readonly instanceCommands?: unknown } | null | undefined)?.instanceCommands, rules = votesRules(regs)
  if (!Array.isArray(makes) || makes.length === 0) return `the program that counts the voices makes no topics: its config names \`instanceCommands\``
  if (rules !== undefined && !(bound.topics.includes(VOICES) && makes.includes('voice') && makes.includes('count'))) return `the standard program is bound to ${DECISIONS} and ${VOICES} together (\`votesBinding\`)`
  if (rules === null) return 'the `rules` in the config of the program that counts the voices are none'
  const mute = [...approvers].find(who => ![...regs.devices].some(d => approverKey(regs, d) === who && quorumApproves(genesis, regs, d) && places.some(topic => can(state, deviceSubjectOf(d), 'write', `topic:${topic}`, regs.timeMs))))
  return mute === undefined ? null : `${mute} can't write in ${votes}, where the voices stand`
}

// Nothing gets around whoever decides

/** Whether an act of this kind can touch a rule: those that can't, or that carry out one, are looked at no further. */
const touches = (a: Pick<AuthorityAssertion, 'relation'>): boolean => rowsOf(a).some(row => 'waits' in row || 'waitsIf' in row)
/** Whether a part of all is asked for, so that it matters how many there are. */
const byShare = (regs: AuthorityRegisters): boolean => {
  const q = regs.quorum!, rules: Partial<DecidingRules> = q.votes === undefined ? q : votesRules(regs) ?? { need: [1, 2] }
  return [rules, ...Object.values(rules.kinds ?? {})].some(r => Array.isArray(r.need) || Array.isArray(r.least))
}

interface Settling {
  readonly author: PrincipalId
  readonly assertions: readonly Pick<AuthorityAssertion, 'relation'>[]
  /** Whether a proposal applied. */
  readonly applied: boolean
  /** Whether there may be others now who decide. */
  readonly others: () => boolean
  /** The registers before, with what other logs decided. */
  readonly relayed: () => AuthorityRegisters
}

/** Why the registers that an entry leaves can't stand, or null: it got around whoever decides, or would leave too few of them. */
export function settled(genesis: AuthorityGenesis, regs: AuthorityRegisters, next: AuthorityRegisters, { author, assertions, applied, others, relayed }: Settling): Refusal | null {
  const was = regs.quorum, is = next.quorum
  if (!applied && !assertions.some(touches)) return null
  const before = relayed(), moved = applied || others()
  if (was !== null && !applied) {
    const changed = was.noticeMs === undefined ? [] : changedIn(regs, next, author, false)
    if (changed.length > 0) return refuse('AUTHORITY_QUORUM_REQUIRED', `this changes the rules of the log (${changed.join(', ')}), which only its quorum does: propose it`)
    if (moved && byShare(regs)) {
      // Whoever takes away others who decide needs fewer voices themselves
      const now = electorate(genesis, next), own = approverKey(regs, author), gone = [...electorate(genesis, before)].find(who => who !== own && !now.has(who))
      if (gone !== undefined) return refuse('AUTHORITY_QUORUM_REQUIRED', `this would take ${gone} out of those who decide, which only they do together: propose it`)
    }
  }
  if (is === null) return null
  // The program of the votes, too, is a part of the rule
  const fresh = !same(was, is) || (is.votes !== undefined && !same(votesRules(regs) ?? null, votesRules(next) ?? null))
  const tooFew = (approvers: QuorumConfig['approvers'], rules: DecidingRules | null | undefined): Refusal | null => {
    const live = quorumApproverAccounts(genesis, next, approvers).size, need = !rules ? 1 : fewest(rules, electorate(genesis, next, approvers).size)
    if (live >= need || (!fresh && live >= Math.min(quorumApproverAccounts(genesis, regs, approvers).size, quorumApproverAccounts(genesis, before, approvers).size))) return null
    return refuse('AUTHORITY_QUORUM_LOCKOUT', `the quorum needs ${need} approvers' accounts and this would leave ${live}: a person counts once, with all their devices and keyrings`)
  }
  if (!fresh && !moved) return null
  const few = tooFew(is.approvers, is.votes === undefined ? { need: next.signers.need ?? 1, ...is } : votesRules(next)) ?? (is.fallback === undefined ? null : tooFew(is.fallback, FALLBACK_RULE))
  if (few !== null) return few
  if (is.votes === undefined) return fresh && quorumApproverAccounts(genesis, next).size > MAX_VOICES ? refuse('AUTHORITY_MALFORMED', TOO_MANY) : null
  const problem = votesProblem(genesis, next, is.votes, fresh ? quorumApproverAccounts(genesis, next) : new Set())
  return problem === null ? null : refuse('AUTHORITY_QUORUM_LOCKOUT', problem)
}
