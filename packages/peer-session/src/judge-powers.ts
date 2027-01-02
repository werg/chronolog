/** Who may do what, and by which rules: roles, grants, rules, invitations, audiences, and what is proposed. One of the four judges of what an entry of the authority says (`authority-fold.ts`). */
import { isAtOrBelow, MAX_AUDIENCES, MAX_RULES_AT, PAGE, rowIdOf, subjectKind, wayTo, type Rule, type RuleRow } from '@chronolog/authority'
import { AUTHORITY_DOMAIN, type PrincipalId } from '@chronolog/canonical'
import { asksFor, proposed, type Acting } from './authority-acting.js'
import { placeOfDomain, settingsAt } from './authority-acts.js'
import { approverKey, isJoined, wrongGrant } from './authority-asked.js'
import { inviteIdOf } from './authority-credentials.js'
import {
  grantKey, latest, MAX_PROPOSAL_TTL_MS, MAX_PROPOSALS, MAX_PROPOSALS_BELOW, MAX_PROPOSALS_PER_ACCOUNT, oldestFirst, proposalIdOf, reject, sameValue,
  wrongRule, type AuthorityRegisters, type AuthorityRejected, type ProposalRegister,
} from './authority-registers.js'
import type { Said } from './authority-relations.js'
import { actsAs } from './authority-rights.js'
import { SETTING_NAMES } from './authority-values.js'

const MAX_GUEST_PROPOSALS = 16, MAX_PROPOSALS_PER_GUEST = 2

/**
 * Drop lapsed proposals, then open `proposal`. Each place has room of its own for those of the people who count there, and some more for those of others.
 * All places below one have room together too. Who has the most of them loses their oldest: so nobody keeps anybody else from proposing.
 */
function queueProposal({ proposals, settings }: Pick<AuthorityRegisters, 'proposals' | 'settings'>, id: string, proposal: ProposalRegister, nowMs: number): void {
  for (const [k, p] of proposals) if (lapsesMs(p) < nowMs) proposals.delete(k)
  proposals.set(id, proposal)
  const atMost = (most: number, each: number, among: (p: ProposalRegister) => boolean): void => {
    // What has passed is of those who decided, and gives way to nothing
    const open = () => latest(id, oldestFirst(proposals, p => p.proposedAtMs)).filter(([, p]) => p.passed === undefined && among(p))
    const mine = open().filter(([, p]) => p.proposerKey === proposal.proposerKey)
    for (const [k] of mine.slice(0, Math.max(0, mine.length - each))) proposals.delete(k)
    for (let all = open(); all.length > most; all = open()) {
      const counts = new Map<string, number>()
      for (const [, p] of all) counts.set(p.proposerKey, (counts.get(p.proposerKey) ?? 0) + 1)
      const top = Math.max(...counts.values())
      proposals.delete(all.find(([, p]) => counts.get(p.proposerKey) === top)![0])
    }
  }
  const guest = proposal.guest === true
  atMost(guest ? MAX_GUEST_PROPOSALS : MAX_PROPOSALS, guest ? MAX_PROPOSALS_PER_GUEST : MAX_PROPOSALS_PER_ACCOUNT, p => p.at === proposal.at && (p.guest === true) === guest)
  for (const above of wayTo(proposal.at).slice(0, -1)) atMost(settings.get(settingsAt(above))?.limits?.proposals ?? MAX_PROPOSALS_BELOW, Infinity, p => p.at !== above && isAtOrBelow(p.at, above))
}
/** After this nobody can go on with a proposal. */
const lapsesMs = (p: ProposalRegister): number => (p.passed === undefined ? p.expiresAtMs : p.passed.dueMs + MAX_PROPOSAL_TTL_MS)

/** Whoever takes an invitation, for the form of what it gives: a key not yet known. */
const INVITEE = `pid:${'0'.repeat(64)}`

/** Where a part of a domain's settings is sealed, its topic says itself what holds there, so nothing above reaches it. */
function hold(act: Acting, rule: Rule): void {
  if (rule.ways.length > 0 || rule.to !== undefined || rule.at === '/') return
  for (const part of SETTING_NAMES) if (rule.may.includes(part)) for (const domain of [...act.next.domainFinality.keys()]) if (domain !== AUTHORITY_DOMAIN && isAtOrBelow(placeOfDomain(domain), rule.at)) act.decides().holdSettings(act.next, part, domain, act.nowMs + 1, { decided: act.entry.id })
}

/** The statements that are judged here. */
export type PowersSaid =
  | 'grant' | 'revoke_grant' | 'role' | 'capability' | 'default_role' | 'branch_policy' | 'rule' | 'end' | 'invite' | 'revoke_invite' | 'audience'
  | 'propose' | 'voice' | 'carry_out' | 'withdraw_proposal'

/** Who may do what, and by which rules: roles, grants, rules, invitations, audiences, and what is proposed: why `a` can't be, null once it is done, and undefined for a statement of another judge. */
export function judgePowers(act: Acting, a: Said, index: number): AuthorityRejected | null | undefined {
  const { next, declared, entry, nowMs, decided, author, made, genesis, regs, check, me, before } = act
  switch (a.relation) {
    case 'grant':
    case 'revoke_grant': {
      const revoke = a.relation === 'revoke_grant'
      const subject = act.holderOf(a.subject)
      const key = grantKey(subject, a.role, a.target)
      if (revoke && !next.grants.has(key)) return reject('AUTHORITY_MALFORMED', `no grant of ${a.role} on ${a.target} to ${a.subject}`)
      const wrong = revoke ? null : wrongGrant(next, { subject, role: a.role, target: a.target })
      if (wrong !== null) return wrong
      if (!revoke && subjectKind(a.subject) === 'device' && !/^pid:[0-9a-f]{64}$/u.test(a.subject)) {
        return reject('AUTHORITY_MALFORMED', `not a device key: ${a.subject}`)
      }
      if (revoke) next.grants.delete(key)
      else { act.welcome(subject); act.putGrant(subject, a.role, a.target, a.relation === 'grant' ? a.untilMs : undefined) }
      break
    }
    case 'role': {
      const refused = act.takes(a, 'defining a role')
      if (refused !== null) return refused
      if (!next.roleDefs.has(a.name) && (declared.get(a.name) ?? (declared.has(a.name) ? undefined : next.audiences.get(a.name))) !== undefined) {
        return reject('AUTHORITY_MALFORMED', `${a.name} is an audience of this page`)
      }
      if (a.name === 'owner') return reject('AUTHORITY_MALFORMED', 'the owner role holds every runtime capability, always')
      if (a.caps === null) {
        if ([...next.grants.values()].some(g => g.role === a.name)) return reject('AUTHORITY_MALFORMED', `grants still name ${a.name}: revoke them first`)
        next.roleDefs.delete(a.name)
        break
      }
      next.roleDefs.set(a.name, { name: a.name, label: a.label, caps: [...a.caps].sort() })
      break
    }
    case 'capability': {
      const refused = act.takes(a, 'declaring a capability')
      if (refused !== null) return refused
      for (const r of a.defaultRoles ?? []) {
        const def = next.roleDefs.get(r)
        if (def === undefined) return reject('AUTHORITY_MALFORMED', `no role ${r}`)
        if (!def.caps.includes(a.name)) {
          next.roleDefs.set(r, { ...def, caps: [...def.caps, a.name].sort() })
        }
      }
      next.capabilities.set(a.name, { label: a.label, ...(a.description !== undefined ? { description: a.description } : {}) })
      break
    }
    case 'rule': {
      const { relation: _, instead, ...rule } = a, problem = wrongRule(rule)
      if (problem !== null) return reject('AUTHORITY_MALFORMED', problem)
      if (instead !== undefined && !act.endRule(instead)) return reject('AUTHORITY_RULE_UNKNOWN', `there is no rule ${instead}`)
      if ((next.ruleAt.get(rule.at)?.length ?? 0) >= MAX_RULES_AT) return reject('AUTHORITY_MALFORMED', `${rule.at} has ${MAX_RULES_AT} rules: end one, or put this in the place of one`)
      const row: RuleRow = { ...rule, id: rowIdOf(decided?.proposal ?? entry.id, index), by: null, author, madeMs: nowMs }
      next.setRule(row)
      made.push(row.id)
      hold(act, row)
      break
    }
    case 'end': {
      if (!act.endRule(a.id)) return reject('AUTHORITY_RULE_UNKNOWN', `there is no rule ${a.id}`)
      break
    }
    case 'default_role': {
      const refused = act.takes(a, 'setting the default role')
      if (refused !== null) return refused
      if (a.role !== null && !next.roleDefs.has(a.role)) return reject('AUTHORITY_MALFORMED', `no role ${a.role}`)
      next.defaultRole = a.role
      break
    }
    case 'branch_policy': {
      const refused = act.takes(a, 'setting who reads a branch')
      if (refused !== null) return refused
      if (a.policy === null) next.branchPolicies.delete(a.branch)
      else next.branchPolicies.set(a.branch, a.policy)
      break
    }
    case 'invite': {
      const wrong = wrongGrant(next, { subject: INVITEE, role: a.role, target: PAGE })
      if (wrong !== null) return wrong
      if (a.expiresAtMs <= nowMs) return reject('AUTHORITY_MALFORMED', 'this invitation is over already')
      const id = inviteIdOf(a.publicKeyHex)
      if (next.invites.has(id)) return reject('AUTHORITY_MALFORMED', 'this invite key is already used')
      next.invites.set(id, { publicKeyHex: a.publicKeyHex, role: a.role, maxUses: a.maxUses, madeAtMs: nowMs, expiresAtMs: a.expiresAtMs, uses: 0, revoked: false, redeemers: [], waiting: [], ...(a.accountDigest !== undefined ? { accountDigest: a.accountDigest } : {}) })
      break
    }
    case 'revoke_invite': {
      const inv = next.invites.get(a.inviteId)
      if (inv === undefined) return reject('AUTHORITY_MALFORMED', 'no such invite')
      // One that is over gives nothing any more
      const refused = inv.expiresAtMs <= nowMs ? act.need('admit', PAGE, 'withdrawing an invite') : null
      if (refused !== null) return refused
      next.invites.set(a.inviteId, { ...inv, revoked: true })
      break
    }
    case 'propose': {
      if (actsAs(before, me) === null || !isJoined(regs, author)) return reject('AUTHORITY_UNAUTHORIZED', 'whoever was let in proposes something')
      if (a.expiresAtMs <= nowMs || a.expiresAtMs > nowMs + MAX_PROPOSAL_TTL_MS) return reject('AUTHORITY_MALFORMED', `a proposal lapses after now and within ${MAX_PROPOSAL_TTL_MS} ms`)
      const id = proposalIdOf(genesis.logId, a.nonce, a.assertions)
      if (next.proposals.has(id)) return reject('AUTHORITY_MALFORMED', 'this proposal is already pending')
      /** The proposal as it opens where `key` does what it says, or why it can't. */
      const opened = (key: PrincipalId): AuthorityRejected | { readonly ok: true; readonly p: ProposalRegister } => {
        const tried = act.judgeProposed(genesis, regs, key, a.assertions, { proposal: id, met: [], opens: true, ...(a.at === undefined ? {} : { from: a.at }) }, entry, nowMs, check)
        if (!tried.ok) return reject(tried.code, `what is proposed: ${tried.reason}`)
        if (tried.asks.length === 0) return reject('AUTHORITY_NOTHING_ASKED', 'this takes nobody else: do it')
        const ballots = a.fallback === true ? act.decides().fallbackBallots(before, id, a.assertions, author) : act.decides().ballotsOf(before, id, tried.asks, author)
        if ('code' in ballots) return reject(ballots.code, ballots.reason)
        // Those who stand by take the place of the people of one rule, and of no other
        const other = a.fallback === true ? tried.asks.filter(rule => rule !== ballots[0]!.rule) : []
        if (other.length > 0) return asksFor(regs, other, a.assertions)
        return { ok: true, p: proposed(genesis, regs, author, ballots, { assertions: a.assertions, nonce: a.nonce, expiresAtMs: a.expiresAtMs, ...(a.fallback === true ? { fallback: true } : {}) }, nowMs, check) }
      }
      // Anybody who is let in may propose. If they may not do it themselves, somebody has to be able to who has a voice in it: it is done in the name of one who said yes (`doersOf`)
      let opens = opened(author)
      if (!opens.ok && opens.code === 'AUTHORITY_UNAUTHORIZED') for (const key of act.decides().doersOf(before, { proposer: author, assertions: a.assertions })) {
        const as = key === author ? opens : opened(key)
        if (as.ok && act.decides().voiceRefused(before, as.p, key, nowMs) === null) { opens = as; break }
      }
      if (!opens.ok) return opens
      const { p } = opens
      if (a.fallback === true && p.guest === true) return reject('AUTHORITY_UNAUTHORIZED', 'only those who stand by take the place of the others')
      queueProposal(next, id, p, nowMs)
      break
    }
    case 'voice': {
      const p = next.proposals.get(a.proposalId), who = approverKey(regs, author)
      if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
      if (actsAs(before, me) === null || !isJoined(regs, author)) return reject('AUTHORITY_UNAUTHORIZED', 'only somebody of this log has a voice')
      if (nowMs > lapsesMs(p)) return reject('AUTHORITY_PROPOSAL_EXPIRED', 'the proposal lapsed')
      if (a.says === 'stop') {
        if (p.passed === undefined) return reject('AUTHORITY_PROPOSAL_WAITS', 'nothing is decided yet that could be stopped: say no')
        const stops = act.decides().stopsOf(before, p, author, nowMs)
        if ('code' in stops) return reject(stops.code, stops.reason)
        for (const [key, { atMs }] of [...next.stops]) if (nowMs > atMs + act.decides().STOPS_MS) next.stops.delete(key)
        for (const { key, who } of stops) next.stops.set(key, { who: [...new Set([...next.stops.get(key)?.who ?? [], who])].sort(), atMs: nowMs })
        next.proposals.delete(a.proposalId)
        break
      }
      const refused = act.decides().counted(before, p, nowMs) === null ? { code: 'AUTHORITY_PROPOSAL_EXPIRED' as const, reason: 'no voice on it counts any more' } : act.decides().voiceRefused(before, p, author, nowMs)
      if (refused !== null) return reject(refused.code, refused.reason)
      const said = Object.hasOwn(p.voices, who) ? p.voices[who] : undefined
      const also = said !== undefined && sameValue(said.says, a.says) ? said.by.filter(d => d !== author).slice(-7) : []
      next.proposals.set(a.proposalId, { ...p, voices: { ...p.voices, [who]: { by: [...also, author], says: a.says } } })
      break
    }
    case 'carry_out': {
      const p = next.proposals.get(a.proposalId)
      if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
      if (actsAs(before, me) === null || !isJoined(regs, author)) return reject('AUTHORITY_UNAUTHORIZED', 'whoever was let in goes on with a proposal')
      if (nowMs > lapsesMs(p)) return reject('AUTHORITY_PROPOSAL_EXPIRED', 'the proposal lapsed')
      if (entry.shown.length === 0) break
      const says = act.decides().readOutcome(genesis.logId, regs, p, entry.shown, nowMs, check!)
      if ('code' in says) return reject(says.code, says.reason)
      const now = act.decides().withOutcome(p, says, nowMs)
      if (now === null) next.proposals.delete(a.proposalId); else next.proposals.set(a.proposalId, now)
      break
    }
    case 'withdraw_proposal': {
      const p = next.proposals.get(a.proposalId)
      if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
      if (!isJoined(regs, author) || approverKey(regs, author) !== p.proposerKey) return reject('AUTHORITY_UNAUTHORIZED', 'only its proposer withdraws a proposal')
      if (p.passed !== undefined) return reject('AUTHORITY_UNAUTHORIZED', 'it has passed, and is of those who decided it: whoever said yes can say something else until it is carried out')
      next.proposals.delete(a.proposalId)
      break
    }
    case 'audience': {
      const refused = act.takes(a, 'declaring an audience')
      if (refused !== null) return refused
      if (next.roleDefs.has(a.name)) return reject('AUTHORITY_MALFORMED', `${a.name} is a role, which asks for itself`)
      const held = declared.has(a.name) ? declared.get(a.name) : next.audiences.get(a.name)
      if (a.question === null && held === undefined) return reject('AUTHORITY_MALFORMED', `no audience ${a.name}`)
      declared.set(a.name, a.question ?? undefined)
      const names = new Set([...next.audiences.keys()].filter(name => !next.roleDefs.has(name)))
      for (const [name, question] of declared) { if (question === undefined) names.delete(name); else names.add(name) }
      if (names.size > MAX_AUDIENCES) return reject('AUTHORITY_MALFORMED', `a page declares at most ${MAX_AUDIENCES} audiences`)
      break
    }
    default: return void (a.relation satisfies Exclude<Said['relation'], PowersSaid>)
  }
  return null
}
