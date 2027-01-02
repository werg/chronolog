/** Who is who: keys, accounts, keyrings, agents, people coming in and going, recovery, seats and names. One of the four judges of what an entry of the authority says (`authority-fold.ts`). */
import {
  accountSubject, agreesOf, ANYONE, CONFIRMED_CAPABILITIES, fromOf, isAtOrBelow, MAX_LOANS, nameAt, NEVER, PAGE, PAGE_WORDS, placeOfNamed, roleOf, RUNTIME_CAPABILITIES, setOf,
  subjectKind, MEMBERS, wayTo, type Condition, type Place, type Power, type PowerRow, type Who,
} from '@chronolog/authority'
import type { Via } from '@chronolog/authority/rights'
import { AUTHORITY_DOMAIN, bytesToHex, hexToBytes, principalOf, type KeyHex, type PrincipalId } from '@chronolog/canonical'
import { throwHostFault, verifyMLDSA65Sync } from '@chronolog/crypto'
import { copyBySealing } from '@chronolog/kernel'
import { PROGRAM_WORD } from '@chronolog/protocol'
import type { Acting } from './authority-acting.js'
import { takenBy, targetOf } from './authority-acts.js'
import { AGENT_ACCOUNT } from './asked-right.js'
import { approvedAccount, capable, entersNamed, isJoined, isMember, namedOnPage, rulesOf, validatesFor, votersFrom, waitsToEnter } from './authority-asked.js'
import { acceptedBy, inviteRedeemMessage, joinWaits, signsInAgain, verifyJoinAttestation, vouches, worksForSomebody } from './authority-credentials.js'
import {
  admissionKey, cameInThrough, displayNameKey, domainFactKey, domainFinalityAt, domainPrivacyAt, groupMemberKey, groupNestingProblem, inviteAccountDigest,
  MAX_RECOVERY_REQUESTS, memberIndex, queueJoinRequest, queueRecoveryRequest, recoveryShareCount, reject, seatSide, type AgentRegister,
  type AuthorityRejected, type InviteRegister, type JoinRequest,
} from './authority-registers.js'
import { readStatement, type Said } from './authority-relations.js'
import { can, cohortUntil, lacksOf, rightUntil } from './authority-rights.js'
import { nameOf } from './authority-rows.js'
import { liveDevices, type SeatDigests } from './authority-seats.js'
import type { JoinAttestationBody } from './authority-statements.js'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import { hasOrder } from './domain-records.js'
import { settlementOf } from './log-anchors.js'
import { afterPresence, afterStanding } from './member-draw.js'
import { ANSWER_MS, nextCall, VOTING_PERIODS } from './periods.js'

/** Agents that one person answers for and devices that loans made for them, at once. */
const MAX_KEYS_FOR_A_PERSON = 64
/** So long an agent waits for the person who was asked to answer for it. */
const OFFER_MS = 14 * 24 * 60 * 60 * 1000

export const digestsOf = (a: { readonly changingHex: string; readonly lastingHex: string | null }): SeatDigests =>
  ({ changing: hexToBytes(a.changingHex), ...(a.lastingHex !== null ? { lasting: hexToBytes(a.lastingHex) } : {}) })

/** Where rights at a place are asked. (None are asked of `<topic> keys <group>` by itself.) */
const targetAt = (place: Place): string => targetOf(place) ?? PAGE
/** The line by which the author has `admit` at a place, the best of several: a tied one only where there is no other. Undefined: they let somebody in by what is their own. */
const admitting = (act: Acting, place: Place): Via | undefined => act.via('admit', targetAt(place))[0]
/** Whether what a statement takes its author has by a tied loan alone, which names nobody who decides. */
const byTied = (act: Acting, a: Said): boolean => takenBy(a, act.next, act.regs)!.some(({ word, target }) => act.via(word, target)[0]?.tied === true)
const TIED = (what: string): AuthorityRejected => reject('AUTHORITY_TIED', `${what} isn't for a tied loan to say: let the person do it whose power it is`)

/** Let somebody in at a place by this line. By a tied one they are in for as long as it holds, until somebody lets them in by more. */
const letInAt = (act: Acting, who: Who, place: Place, line?: Via): void => { act.admitAt(who, place, line?.tied === true ? line.id : undefined) }
/** Whether somebody is in at a place: let in at it or above, or given something there by name. */
const isInAt = ({ next, at }: Acting, who: Who, place: Place): boolean =>
  wayTo(place).some(above => next.admissions.has(admissionKey(who, above))) || next.powersOf(who).some(p => p.from === undefined && isAtOrBelow(place, p.at) && at <= (p.until ?? NEVER))
/**
 * Somebody came in by themselves. They are in at `/` if everybody may who reads there. Where only whom the log names comes in, they are in where it does that and nowhere else:
 * whoever was given something at a topic is no reader of what the members (`grp:members`) have at `/` (docs/POWERS.md §3.3). Nor does a key for which nobody vouches become a
 * member by this: where members have more than `@anyone`, the key is known here and goes on having what `@anyone` has, and is let in nowhere.
 */
function comesIn(act: Acting, who: Who): void {
  const { before, at } = act
  // Whoever is in already, by name or by having come before, comes in nowhere new: writing that again would be letting somebody in
  if (isInAt(act, who, '/') || waitsToEnter(act.next, false) || !can(before, act.me, 'read', PAGE, at)) return
  const until = (set: Who, cap: string, target: string): number => cohortUntil(before, set, [cap], target)
  if (subjectKind(who) === 'device' && lacksOf(before, MEMBERS, at, (cap, target) => until(ANYONE, cap, target) >= Math.max(at, until(MEMBERS, cap, target))) !== null) return
  letInAt(act, who, '/')
}

// ---- agents (docs/POWERS.md §6.1) ----

/** An agent's sign-in, as the log keeps it until the agent is let in. */
type AskingAgent = NonNullable<JoinRequest['agent']>
/** How many loans may still follow on this line. Each link says how many may come after it. */
const leftOf = ({ next }: Acting, { links, loans }: Via): number =>
  links.reduce((left, power, i) => Math.min(left, (next.powers.get(power)?.lends ?? MAX_LOANS) - (links.length - 1 - i)), MAX_LOANS - loans)
/** Whether the author could give this themselves now: with each word, by no tied loan, for as long, and with the laws and conditions that these have. */
function couldGive(act: Acting, { may, except = [], at, until = NEVER, laws = [], only = [] }: PowerRow): boolean {
  const { next } = act, target = targetAt(at)
  const gives = (word: string, fits: (line: Via) => boolean = () => true, kept: readonly Condition[] = only): boolean =>
    act.via(word, target, kept).some(line => !line.tied && (line.loans === 0 || !lentOnce(next, word)) && line.until >= until && line.laws.every(law => laws.includes(law)) && leftOf(act, line) > 0 && fits(line))
  const words = new Set(may.flatMap(one => { const role = roleOf(one); return role === null ? [one] : next.words.get(role)?.may ?? [] }))
  // All there is takes somebody who has all there is, and in it words that nobody has named yet. (`device` is no part of what is given)
  const all = (line: Via): boolean => {
    const power = next.powers.get(line.id)
    return power !== undefined && power.may.some(one => { const role = roleOf(one); return one === '*' || (role !== null && next.words.get(role)?.may.includes('*') === true) }) && (power.except ?? []).every(word => except.includes(word))
  }
  return gives('admit', undefined, []) && [...words].every(word => (word !== '*' ? gives(word) : RUNTIME_CAPABILITIES.every(one => PAGE_WORDS.has(one) || one === 'device' || except.includes(one) || gives(one, all))))
}
/** Whether a program lets a word of its own be lent no more than once. */
const lentOnce = ({ bindings }: Acting['next'], word: string): boolean => PROGRAM_WORD.test(word) && [...bindings.values()].some(({ words }) => words !== undefined && Object.hasOwn(words, word) && words[word]!.lend === 'once')
/** Whether the author could give an agent all that it was given, also while it rests, when it has none of it. */
const equalsAgent = (act: Acting, agent: Who): boolean =>
  act.next.powersOf(agent).every(p => p.from !== undefined || couldGive(act, p)) && [...act.next.groupMembers.values()].every(m => m.member !== agent || act.equals(m.group, true))
/** Why nobody can answer for an agent, or null. */
function wrongPerson({ next }: Acting, person: string): AuthorityRejected | null {
  if (next.agents.has(person) || AGENT_ACCOUNT.test(person)) return reject('AUTHORITY_AGENT', 'a person answers for an agent, and never another agent')
  return next.removedPeople.has(person) || next.banned.has(accountSubject(person)) ? reject('AUTHORITY_UNAUTHORIZED', `${person} was removed or banned`) : null
}
function fullPerson({ next }: Acting, person: string): AuthorityRejected | null {
  const theirs = [...next.agents.values()].filter(a => a.person === person).length + [...next.deputies].filter(([key, d]) => d.account === person && !next.revoked.has(key)).length
  return theirs >= MAX_KEYS_FOR_A_PERSON ? reject('AUTHORITY_AGENT', `one person answers for ${MAX_KEYS_FOR_A_PERSON} agents and devices by a loan at most: end one first`) : null
}
/** Why an account can't begin to be an agent, or null: what it is given would otherwise be somebody else's, here or as soon as they sign in. */
function wrongAgent({ next, genesis }: Acting, id: string): AuthorityRejected | null {
  if (!AGENT_ACCOUNT.test(id)) return reject('AUTHORITY_AGENT', `the account of an agent begins with \`agent:\`, so that no sign-in names a person by it: not ${id}`)
  const who = accountSubject(id)
  return (memberIndex(next).devices.get(who)?.size ?? 0) > 0 || next.seats.has(who) || next.powersOf(who).length > 0 || (memberIndex(next).memberOf.get(who) ?? []).length > 0 || id === genesis.creatorAccountId
    ? reject('AUTHORITY_AGENT', `${id} is somebody here already`) : null
}
/** What an agent's keys did ends, those that it had before too: their loans, and the devices that they made, and what these did. */
function endByKeys(act: Acting, agent: string): void {
  const { next } = act, { key: last, former = [] } = next.agents.get(agent)!, keys = new Set<PrincipalId>([...former, ...(last === null ? [] : [last])])
  for (let before = -1; before !== keys.size;) { before = keys.size; for (const [key, { made }] of next.deputies) if (keys.has(made.key)) keys.add(key) }
  for (const row of [...next.powers.values()]) if (row.from !== undefined && (row.lender === accountSubject(agent) || keys.has(row.made.key))) act.endPower(row.id)
  for (const key of keys) if (next.deputies.has(key) && !next.revoked.has(key)) act.removeDevice(key)
}
/** An agent has no key any more: nothing counts that it has or lent, until it gets another. */
function unkey(act: Acting, agent: string): void {
  const had = act.next.agents.get(agent)!
  if (had.key === null) return
  if (!act.next.revoked.has(had.key)) act.removeDevice(had.key)
  act.next.agents.set(agent, { ...had, key: null, former: [...new Set([...had.former ?? [], had.key])].sort() })
}
/** Give an agent its key. */
function keyFor(act: Acting, agent: string, key: PrincipalId, sure: boolean): void {
  const { next } = act
  act.enrol(key)
  act.seated.add(key)
  next.accounts.set(key, agent)
  // By the word of a sign-in service alone it is as unsure as a device that came so
  if (!sure) next.settledJoins.set(key, false)
  next.agents.set(agent, { ...next.agents.get(agent)!, key })
}
/**
 * An agent comes in that its person made by signing in (`AgentSignIn`): with its key, which signed for it, and with what they lend it. A sign-in alone says that this is their will,
 * so what they lend has none of the words that a device lacks by that, whatever its person has. `joins`: nobody was asked, and then its person is in where it is, or could be.
 */
export function letAgentIn(act: Acting, key: PrincipalId, person: string, { id, at: place, page, lends }: AskingAgent, joins = true): AuthorityRejected | null {
  const { next } = act, who = accountSubject(id), lender = accountSubject(person)
  const wrong = wrongAgent(act, id) ?? wrongPerson(act, person) ?? fullPerson(act, person)
  if (wrong !== null) return wrong
  if (act.met(key)) return reject('AUTHORITY_AGENT', 'an agent takes a key that this log has not met before')
  if (joins && !isInAt(act, lender, place) && (place !== '/' || waitsToEnter(next, false))) return reject('AUTHORITY_SELF_ADMISSION_REJECTED', `${person} is not in at ${place}: an agent is made where its person is`)
  next.joinRequests.delete(key)
  next.agents.set(id, { person, key: null, ...(page === undefined ? {} : { page }), made: act.made })
  keyFor(act, id, key, !joins && act.withheld === null)
  letInAt(act, who, place)
  for (const power of lends) {
    // Each has its number, also one that nothing is left of
    const row = act.nextRow(), may = power.may.filter(word => !CONFIRMED_CAPABILITIES.has(word))
    if (may.length === 0) continue
    const except = [...new Set([...power.except ?? [], ...CONFIRMED_CAPABILITIES])].sort()
    const refused = act.givePower({ ...power, who, may, ...(may.includes('*') ? { except } : {}) }, row, { lender })
    if (refused !== null) return refused
  }
  return null
}
/** Whether the key of an agent that a sign-in makes signed for it (`rekey`). What the other statements of that entry say, the fold has looked at (`Joining.agent`). */
const signedForItself = ({ entry, genesis }: Acting, { id }: AskingAgent, person: string): boolean => {
  const rekey = entry.says.map(({ relation, value }) => readStatement(relation, value)).find(a => a?.relation === 'rekey')
  return rekey?.relation === 'rekey' && rekey.key !== null && acceptedBy(genesis.logId, id, person, rekey.key)
}
/** A key becomes a device of the person for whom the author has a loan of `device`, and goes as far as that one. It lets nobody in: that person is, or isn't. */
function makeDeputy(act: Acting, key: PrincipalId, place: Place): AuthorityRejected | null {
  const { next } = act, lines = act.via('device', targetAt(place)).filter(line => line.loans > 0)
  if (act.met(key) || next.joinRequests.has(key)) return reject('AUTHORITY_AGENT', 'a device that a loan makes has a key that this log has not met before')
  const loose = lines.filter(line => !line.tied), line = loose.find(l => leftOf(act, l) > 0), from = line?.head == null ? undefined : nameOf(line.head)
  if (lines.length === 0) return act.need('device', targetAt(place), 'making a device by a loan') ?? reject('AUTHORITY_UNAUTHORIZED', 'nobody lent you `device` there. A device of your own is admitted as your `account`')
  if (loose.length === 0) return reject('AUTHORITY_TIED', 'a tied loan makes no device: lend on by it')
  if (line === undefined) return reject('AUTHORITY_LENT', 'this loan goes on no further, and so makes no device')
  if (from?.startsWith('acct:') !== true) return reject('AUTHORITY_UNAUTHORIZED', 'whoever lent `device` has no account that this could be a device of')
  const account = from.slice('acct:'.length), full = fullPerson(act, account)
  if (full !== null) return full
  act.enrol(key)
  act.seated.add(key)
  next.deputies.set(key, { account, loan: line.id, made: act.made })
  // It has what that loan gives and no more: by a loan to it from that one, which ends with it
  return act.givePower({ who: deviceSubjectOf(key), may: ['*'], at: place, from: line.id }, act.nextRow())
}

// ---- coming in and going ----

/** A group and every one that it is in. */
function over({ next }: Acting, group: string): ReadonlySet<string> {
  const all = new Set([group])
  for (const name of all) for (const m of next.groupMembers.values()) if (m.member === name) all.add(m.group)
  return all
}
/** Whether a rule counts whoever is in this group, by its name or by one that it is in. */
function isCounted(act: Acting, group: string): boolean {
  const all = over(act, group)
  return [...act.next.rules.values()].some(rule => agreesOf(rule).some(({ of }) => all.has(of)))
}
/** Why a group can't have any more what it was given, or what one that it is in was, now that others come into it. */
function unfit(act: Acting, group: string): AuthorityRejected | null {
  for (const name of over(act, group)) for (const power of act.next.powersOf(name)) { const wrong = act.unfit(power); if (wrong !== null) return wrong }
  return null
}
/** Somebody who is taken off the page doesn't come back by the seat they have in another log. */
function bar(act: Acting, name: string, seat: number): void {
  const source = act.next.sources.get(name)
  if (source !== undefined && !source.out.includes(seat)) act.next.sources.set(name, { ...source, out: [...source.out, seat] })
}
function barSeats(act: Acting, who: string): void {
  for (const [group] of act.next.sources.size === 0 ? [] : memberIndex(act.next).memberOf.get(who) ?? []) {
    const from = fromOf(group), seen = act.next.groupMembers.get(groupMemberKey(group, who))?.seen
    if (from !== null && seen !== undefined) bar(act, from.source, seen.seat)
  }
}
/**
 * Note through which keyring `device` comes in, when `author` lets it in: its own, its vote's, or the one its
 * admitter came with. A device is a person come back; a keyring is nobody, and stands as whoever let it in.
 */
function letIn(act: Acting, device: PrincipalId, author: PrincipalId, asKeyring = false): void {
  const keyring = act.next.keyringScopes.has(author) ? author : act.decided?.keyring
  const own = act.next.returned.get(author)
  const atMs = keyring !== undefined && !asKeyring && !signsInAgain(act.before, act.at) ? act.nowMs : own?.atMs
  const keyringHex = keyring ?? own?.keyringHex
  if (keyringHex !== undefined) act.next.returned.set(device, { keyringHex, ...(atMs !== undefined ? { atMs } : {}) })
  else act.next.returned.delete(device)
}
// A device let in from its join request takes the name its join carried, for the identity it
// claimed it for (an admitter binding it to another account names no one)
function adoptRequestName(act: Acting, device: PrincipalId, request: JoinRequest | undefined): void {
  if (request?.displayName === undefined || act.next.accounts.get(device) !== request.accountId) return
  act.next.displayNames.set(displayNameKey(device, request.accountId), request.displayName)
}
/** Whether this fact also redeems an invitation that was made after `account` was removed. */
function invitedSince(act: Acting, account: string): boolean {
  const redeemed = act.joinParts[1]
  const invite = redeemed?.relation === 'redeem' ? act.next.invites.get(redeemed.inviteId) : undefined
  return invite !== undefined && invite.made.atMs > act.next.removedPeople.get(account)!
}
/** Whoever comes by this invitation (an account or, signed in as none, a key) has what it gives, and waits no longer. */
export function giveInvited(act: Acting, inviteId: string, who: Who, gives: readonly Power[]): AuthorityRejected | null {
  const refused = act.giveGuest(gives, who, inviteId), invite = act.next.invites.get(inviteId)
  if (refused !== null || invite === undefined) return refused
  act.next.invites.set(inviteId, { ...invite, waiting: invite.waiting.filter(w => w !== who), redeemers: invite.redeemers.includes(who) ? invite.redeemers : [...invite.redeemers, who] })
  return null
}
/** What somebody has under one key or name is another's from now on: under the same ids, so that what was lent from it goes on. */
function moveAll(act: Acting, from: Who, to: Who): void {
  const { next } = act
  for (const power of next.powersOf(from)) next.setPower({ ...power, who: to })
  for (const [set] of memberIndex(next).memberOf.get(from) ?? []) {
    const had = next.groupMembers.get(groupMemberKey(set, from)), own = next.groupMembers.get(groupMemberKey(set, to))
    if (had === undefined) continue
    next.groupMembers.delete(groupMemberKey(set, from))
    if (own === undefined || (had.until ?? NEVER) > (own.until ?? NEVER)) next.groupMembers.set(groupMemberKey(set, to), { ...had, member: to })
  }
  for (const at of act.admittedAt(from)) {
    const { tie } = next.admissions.get(admissionKey(from, at))!
    next.admissions.delete(admissionKey(from, at))
    act.admitAt(to, at, tie)
  }
  // (and the invitations that they took)
  for (const [id, invite] of [...next.invites]) if (invite.redeemers.includes(from)) next.invites.set(id, { ...invite, redeemers: [...new Set(invite.redeemers.map(who => (who === from ? to : who)))] })
  act.given.add(to)
}
/** Whether somebody has all that an invitation gives. (One that gives all there is, or ends, always gives something.) */
const hasAll = ({ before, next, at }: Acting, who: Who, { gives }: InviteRegister): boolean => gives.every(power => {
  const words = power.may.flatMap(one => { const role = roleOf(one); return role === null ? [one] : next.words.get(role)?.may ?? [] })
  return !words.includes('*') && words.every(word => can(before, who, word, targetAt(power.at), at) && rightUntil(before, who, word, targetAt(power.at)) >= (power.until ?? NEVER))
})
/** What an agent was given for as long as somebody answers for it goes with them. The rest waits for the next one. */
function endWithPerson(act: Acting, agent: string, place: Place): void {
  for (const p of act.next.powersOf(accountSubject(agent))) if (p.endsWithPerson === true && isAtOrBelow(p.at, place)) act.endPower(p.id)
}
/** Take somebody out of a place below `/` and of all that is below it. They keep what they have elsewhere: no place decides for another. */
function takeOut(act: Acting, who: Who, place: Place): boolean {
  const { next } = act, below = (at: Place): boolean => isAtOrBelow(at, place)
  const powers = next.powersOf(who).filter(p => below(p.at)), admitted = act.admittedAt(who).filter(below)
  const members = (memberIndex(next).memberOf.get(who) ?? []).map(([group]) => group).filter(group => next.groupMembers.has(groupMemberKey(group, who)) && below(placeOfNamed(fromOf(group)?.source ?? group).at))
  if (powers.length + admitted.length + members.length === 0) return false
  for (const { id } of powers) act.endPower(id)
  for (const at of admitted) next.admissions.delete(admissionKey(who, at))
  for (const group of members) next.groupMembers.delete(groupMemberKey(group, who))
  for (const [agent, { person }] of next.agents) if (person !== null && accountSubject(person) === who) endWithPerson(act, agent, place)
  act.narrowed = true
  return true
}
/** Take a person out of the log with all they have here. */
function removePerson(act: Acting, accountId: string): AuthorityRejected | null {
  const { next } = act, who = accountSubject(accountId)
  if (accountId === act.genesis.creatorAccountId || next.accounts.get(act.creatorKey) === accountId) return reject('AUTHORITY_UNAUTHORIZED', 'nobody removes the person who made the page')
  const devices = act.devicesOf(who), isIn = act.admittedAt(who).length > 0 || next.powersOf(who).length > 0 || (memberIndex(next).memberOf.get(who) ?? []).length > 0
  if (devices.length === 0 && !isIn && (!next.agents.has(accountId) || next.removedPeople.has(accountId))) return reject('AUTHORITY_MALFORMED', `${accountId} is not on this page`)
  barSeats(act, who)
  for (const [key, { account }] of [...next.deputies]) if (account === accountId && !next.revoked.has(key)) act.removeDevice(key)
  for (const d of devices) act.removeDevice(d)
  // Their agents rest until somebody else answers for them
  for (const [agent, had] of [...next.agents]) {
    if (had.person === accountId || agent === accountId) { endWithPerson(act, agent, '/'); unkey(act, agent); next.agents.set(agent, { ...next.agents.get(agent)!, person: null }) }
    if (had.offer?.person === accountId || agent === accountId) { const { offer: _, ...rest } = next.agents.get(agent)!; next.agents.set(agent, rest) }
  }
  for (const [keyring, o] of [...next.keyringOwners]) if (o.accountId === accountId) act.removeDevice(keyring)
  act.takeAll(who)
  for (const [device, q] of [...next.joinRequests]) if (q.accountId === accountId) next.joinRequests.delete(device)
  next.joinGroups.delete(accountId)
  next.displayNames.delete(accountSubject(accountId))
  next.removedPeople.set(accountId, act.nowMs)
  return null
}
/** Somebody asked to come in, and signed in for it. */
function asked(act: Acting, device: PrincipalId, { accountId, groups = [] }: JoinRequest, as = accountId): void {
  if (accountId === undefined || as !== accountId) return
  act.evidence.push({ kind: 'asked', device, account: accountId })
  act.signedInWith(accountId, groups)
}

/** The statements that are judged here. */
export type IdentitySaid =
  | 'admit' | 'agent' | 'rekey' | 'revoke_device' | 'revoke_keyring' | 'group' | 'group_member' | 'answer_join' | 'join' | 'redeem' | 'ban' | 'withdraw' | 'hide' | 'guardians' | 'recovery_request' | 'recovery_number' | 'recovery_share' | 'cancel_recovery' | 'recover'
  | 'remove_person' | 'refresh' | 'stands' | 'present' | 'seat_secret' | 'new_seat' | 'display_name'

/** Who is who: keys, accounts, keyrings, agents, people coming in and going, recovery, seats and names: why `a` can't be, null once it is done, and undefined for a statement of another judge. */
export function judgeIdentity(act: Acting, a: Said): AuthorityRejected | null | undefined {
  const { entry, nowMs, author, at, before, next, creatorKey, evidence, withheld, genesis, heirs, given, regs, offered, me, ruled, again, secrets, anew } = act
  switch (a.relation) {
    case 'admit': {
      const { key, at: place, as } = a, account = as !== undefined && 'account' in as ? as.account : undefined, keyring = as !== undefined && 'keyring' in as ? as : undefined
      if (key === creatorKey && author !== creatorKey) {
        return reject('AUTHORITY_UNAUTHORIZED', 'only the creator changes the creator key')
      }
      if (act.isKeyring(key)) return reject('AUTHORITY_RECOVERY_KEYRING', 'only guardians change the recovery keyring')
      if (a.hostKeyHex !== undefined) next.hostKeys.set(key, a.hostKeyHex as KeyHex)
      if (as !== undefined && 'device' in as) {
        const refused = makeDeputy(act, key, place)
        if (refused !== null) return refused
        break
      }
      const held = next.accounts.get(key), line = admitting(act, place)
      if (place !== '/') {
        // Below `/` nobody says whose a key is, and nobody brings back one that was taken out of the log
        if (next.revoked.has(key) || next.banned.has(deviceSubjectOf(key)) || (held !== undefined && (next.removedPeople.has(held) || next.banned.has(accountSubject(held))))) return reject('AUTHORITY_UNAUTHORIZED', 'this key was removed from the log or banned, which is decided at `/`')
        if (next.deputies.has(key) || next.keyringScopes.has(key)) return reject('AUTHORITY_AGENT', 'this key is somebody\'s already: let them in')
        const refused = act.need('admit', targetAt(place), `letting a key in at ${place}`)
        if (refused !== null) return refused
        // One that waits at `/` goes on waiting there
        if (!next.devices.has(key)) act.enrol(key)
        letInAt(act, act.holderOf(deviceSubjectOf(key)), place, line)
        break
      }
      // A person's own confirmed key says of a device that signed in as them that it is theirs, or of the key of an agent that they answer for. That lets nobody in, so it takes no right to
      const owner = act.ownerOf(author)
      if (account !== undefined && next.settledJoins.get(key) === false && held === account &&
        (account === owner || (owner !== undefined && next.agents.get(account)?.person === owner) || (author in next.signers.proofs && can(before, accountSubject(account), 'govern', PAGE, at)))) {
        next.settledJoins.set(key, true)
        act.confirms(key)
        evidence.push({ kind: 'vouched', device: key, account })
        break
      }
      if (next.deputies.has(key)) return reject('AUTHORITY_AGENT', 'this key is a device that a loan made, and nothing else here')
      if ((account !== undefined && next.agents.has(account)) || (as !== undefined && held !== undefined && next.agents.has(held))) return reject('AUTHORITY_AGENT', 'an agent has one key, and `rekey` gives it another')
      // (one that it had before is out for good: it would act for the agent again, beside the key that this has now or while it rests)
      if (held !== undefined && next.agents.has(held) && next.agents.get(held)!.key !== key) return reject('AUTHORITY_AGENT', 'an agent had this key before, and it does not come back: `rekey` gives the agent another')
      const removed = next.revoked.has(key)
      // Whoever has an account adds devices to it by themselves (the word `device`). That lets nobody in either: they are in where they are
      // (a key that is somebody already, or asks as somebody else, brings more than itself: that is for who lets people in. A device that only signed in lacks `device` until it is confirmed)
      // While statements are judged, every writer of group memberships also adds to `given` (settleSources writes without it, but runs after them all).
      const fresh = (): boolean => {
        const subject = deviceSubjectOf(key)
        return !act.met(key) && next.powersOf(subject).length === 0
          && (!(given.has(subject) || memberIndex(regs).memberOf.has(subject)) || (memberIndex(next).memberOf.get(subject) ?? []).length === 0)
      }
      const own = account !== undefined && account === (owner ?? next.accounts.get(author)) && !removed && (held === account || fresh()) && (!next.joinRequests.has(key) || next.joinRequests.get(key)!.accountId === account)
      const refused = own ? act.need('device', PAGE, 'adding a device') : act.letting(key, 'admitting a key')
      if (refused !== null) return refused
      if (keyring !== undefined && keyring.hostHeld !== false && key in next.signers.proofs) return reject('SIGNERS_BY_STEP', "one of the owner's proofs is no key that the service has too")
      const request = next.joinRequests.get(key)
      const verified = (entersNamed(next) ? request?.accountId : undefined) ?? (removed ? undefined : held)
      // A keyring acts for no account: it inherits nothing, so a key never is both
      const scope = next.keyringScopes.get(key)
      // `keyring:` names no account: a keyring is admitted under its scope
      if (account?.startsWith('keyring:') === true) {
        return reject('AUTHORITY_KEYRING_ACCOUNT', `a keyring is admitted as { keyring: '${account.slice('keyring:'.length)}' }, not as account ${account}`)
      }
      if (keyring !== undefined && (request?.accountId !== undefined || verified !== undefined)) {
        return reject('AUTHORITY_KEYRING_ACCOUNT', 'a keyring acts for no account, and this key acts for one')
      }
      if (account !== undefined && scope !== undefined) {
        return reject('AUTHORITY_KEYRING_ACCOUNT', 'this key is a keyring, which acts for no account')
      }
      if (account !== undefined && (next.removedPeople.has(account) || next.banned.has(accountSubject(account)))) {
        return reject('AUTHORITY_UNAUTHORIZED', `${account} was removed or banned: give them something here first`)
      }
      if (keyring !== undefined && scope !== undefined && scope !== keyring.keyring) {
        return reject('AUTHORITY_KEYRING_SCOPE', `this keyring serves ${scope}: remove it before giving it another scope`)
      }
      // What asked to come in as an agent is one once it is answered, and no device of its person's
      if (request?.agent !== undefined) return reject('AUTHORITY_AGENT', 'this key asks to come in as an agent: answer that (`answer_join`)')
      if (request !== undefined) asked(act, key, request, account)
      if (removed || request !== undefined || !next.devices.has(key)) letIn(act, key, author, keyring !== undefined || scope !== undefined)
      act.enrol(key)
      next.revoked.delete(key)
      if (request?.issuer !== undefined) next.confirmedBy.set(key, request.issuer)
      next.joinRequests.delete(key)
      if (account !== undefined) {
        // Approved by somebody who holds what the account holds; else it still rests on the sign-in's word
        const approved = (!removed && approvedAccount(next, key) === account) || (withheld === null && act.equals(accountSubject(account)))
        if (approved && next.settledJoins.get(key) === false && held === account) act.confirms(key)
        // Bound to another account than it signed in as, it is no longer the service's to vouch for
        if (!approved || (next.settledJoins.has(key) && next.accounts.get(key) === account)) next.settledJoins.set(key, approved)
        else next.settledJoins.delete(key)
        act.bind(key, account)
      } else if (removed) {
        // Re-admitted as it was: it keeps its account only when the admitter dominates that
        // account (as binding it anew would need), else it comes back a bare key
        const prior = next.accounts.get(key)
        if (prior !== undefined && !act.equals(accountSubject(prior), true)) next.accounts.delete(key)
      }
      if (keyring !== undefined) {
        next.keyringScopes.set(key, keyring.keyring)
        next.removedKeyrings.delete(key)
        // It is its enroller's; one that is nobody's may be enrolled again by somebody the page approved
        if (next.keyringOwners.get(key)?.accountId === undefined) {
          const accountId = approvedAccount(next, author) ?? next.keyringOwners.get(author)?.accountId
          next.keyringOwners.set(key, { ...(accountId !== undefined ? { accountId } : {}), ...(keyring.hostHeld === false && withheld === null ? { hostHeld: false } : {}), principalHex: author, atMs: nowMs })
        }
        if (entry.along.some(id => bytesToHex(id) === key)) act.agrees(key)
      }
      // A keyring is nobody, and is in nowhere
      if (!own && !next.keyringScopes.has(key)) letInAt(act, act.holderOf(deviceSubjectOf(key)), '/', line)
      adoptRequestName(act, key, request)
      break
    }
    case 'agent': {
      const had = next.agents.get(a.id), who = accountSubject(a.id), mine = act.accountOfAuthor(), line = admitting(act, a.at)
      if (next.removedPeople.has(a.id)) return reject('AUTHORITY_AGENT', `${a.id} has ended for good`)
      if (next.banned.has(who)) return reject('AUTHORITY_BANNED', `${a.id} is banned from the log`)
      const wrong = (a.person === null ? null : wrongPerson(act, a.person)) ?? (had === undefined ? wrongAgent(act, a.id) : null)
      if (wrong !== null) return wrong
      const page = a.page === undefined ? {} : { page: a.page }
      // For oneself: a new one, or one that one answers for, where one is in oneself
      const own = mine !== undefined && !next.agents.has(mine) && !AGENT_ACCOUNT.test(mine) && (had === undefined ? a.person === mine : had.person === mine && (a.person === mine || a.person === null))
      if (!own || (a.person !== null && !isInAt(act, accountSubject(mine), a.at))) {
        // Who answers for an agent does so wherever it is in, so that is for whoever lets people in at each of these places
        for (const place of new Set([a.at, ...(own || had === undefined ? [] : act.admittedAt(who))])) {
          const refused = act.need('admit', targetAt(place), had === undefined ? 'making an agent for somebody else, or where one is not in' : 'saying who answers for an agent')
          if (refused !== null) return refused
          // (the rows don't say who was asked, so nothing else notes by which power that was)
          act.madeBy(admitting(act, place)?.links ?? [])
        }
      }
      if (!own && had !== undefined && !equalsAgent(act, who)) return reject('AUTHORITY_UNAUTHORIZED', `whoever says who answers for ${a.id} could give it all that it was given`)
      if (a.person === null && had !== undefined) { unkey(act, a.id); if (had.person !== null) endWithPerson(act, a.id, '/') }
      const { offer: _, ...was }: AgentRegister = next.agents.get(a.id) ?? { person: null, key: null, made: act.made }
      if (a.person === null) next.agents.set(a.id, { ...was, ...page, person: null })
      else if (own) {
        const full = had === undefined ? fullPerson(act, a.person) : null
        if (full !== null) return full
        next.agents.set(a.id, { ...was, ...(had?.offer === undefined ? {} : { offer: had.offer }), ...page, person: a.person })
      } else {
        // Naming somebody asks them. Who answers now goes on until they sign a `rekey`, and naming that one again takes the question back
        next.agents.set(a.id, { ...was, ...page, ...(was.person === a.person ? {} : { offer: { person: a.person, made: act.made } }) })
      }
      if (!isInAt(act, who, a.at)) letInAt(act, who, a.at, own ? undefined : line)
      break
    }
    case 'rekey': {
      const had = next.agents.get(a.id), mine = act.accountOfAuthor()
      if (had === undefined) return reject('AUTHORITY_AGENT', `there is no agent ${a.id}`)
      // (what a key asked that was taken out since, nobody asks any more)
      const signed = had.key !== null && author === had.key, offered = had.offer !== undefined && nowMs <= had.offer.made.atMs + OFFER_MS && !next.revoked.has(had.offer.made.key) ? had.offer.person : undefined
      const accepts = a.key !== null && mine !== undefined && mine === offered, person = accepts ? offered : had.person
      if (next.banned.has(me) || (!signed && !accepts && (mine === undefined || mine !== had.person))) return reject('AUTHORITY_UNAUTHORIZED', 'the key of an agent changes by that key, or by who answers for it')
      if (a.key === null) { unkey(act, a.id); break }
      if (person === null) return reject('AUTHORITY_AGENT', `nobody answers for ${a.id}: say who does first (\`agent\`)`)
      const key = principalOf(a.key.keyHex), full = accepts ? wrongPerson(act, person) ?? fullPerson(act, person) : null
      if (full !== null) return full
      if (!acceptedBy(genesis.logId, a.id, person, a.key)) return reject('AUTHORITY_ATTESTATION_INVALID', "the agent's new key did not sign this")
      if (act.met(key) || next.joinRequests.has(key)) return reject('AUTHORITY_AGENT', 'an agent takes a key that this log has not met before')
      // Somebody else may have had each key until now, if the last one didn't sign, since one of them may have signed for the next
      if (!signed) endByKeys(act, a.id)
      const sure = withheld === null
      unkey(act, a.id)
      if (!signed) { const { former: _, ...rest } = next.agents.get(a.id)!; next.agents.set(a.id, rest) }
      if (accepts) {
        if (had.person !== null) endWithPerson(act, a.id, '/')
        // What others lent it they lent to an agent of somebody else's
        for (const p of next.powersOf(accountSubject(a.id))) if (p.from !== undefined && p.lender !== accountSubject(person)) act.endPower(p.id)
        const { offer: _, ...rest } = next.agents.get(a.id)!
        next.agents.set(a.id, { ...rest, person })
        // (the rows don't say who was asked)
        evidence.push({ kind: 'answers', agent: a.id, person })
        act.narrowed = true
      }
      keyFor(act, a.id, key, sure)
      break
    }
    case 'revoke_device': {
      if (act.isKeyring(a.principalHex)) return reject('AUTHORITY_RECOVERY_KEYRING', 'clearing the guardians removes the recovery keyring')
      // It is out already
      const out = next.revoked.get(a.principalHex)
      if (out?.keys === 1) break
      // Put out by whoever took the page over, it has nothing more to lose that a row would show
      const refused = out === undefined || a.principalHex === author ? null : act.need('admit', PAGE, 'removing a key for good')
      if (refused !== null) return refused
      act.removeDevice(a.principalHex)
      break
    }
    case 'revoke_keyring': {
      if (!next.keyringScopes.has(a.principalHex)) return reject('AUTHORITY_MALFORMED', 'no such keyring')
      const keeps = new Set(a.keeps)
      // One that this entry put in its place is not one that it let in: it stays, and stands where the old one stood
      const scope = next.keyringScopes.get(a.principalHex), whose = next.keyringOwners.get(a.principalHex)?.accountId, stood = next.returned.get(a.principalHex)
      const inPlace = heirs.filter(heir => whose !== undefined && next.keyringScopes.get(heir) === scope && next.keyringOwners.get(heir)?.accountId === whose)
      for (const heir of inPlace) {
        const itself = next.returned.get(heir)?.keyringHex === a.principalHex
        if (stood !== undefined) next.returned.set(heir, stood)
        else if (itself) next.returned.delete(heir)
      }
      // What came in through a keyring that is kept stays with it
      const gone = cameInThrough(next.returned, a.principalHex, device => device === author || inPlace.includes(device) || keeps.has(deviceSubjectOf(device).slice(4)))
      for (const device of [a.principalHex, ...gone]) act.removeDevice(device)
      break
    }
    case 'group_member': {
      const group = nameAt(a.group, a.at), member = act.holderOf(act.whoAt(a.member, a.at)), key = groupMemberKey(group, member), line = admitting(act, a.at)
      if (a.remove === true) {
        if (!next.groupMembers.has(key)) return reject('AUTHORITY_MALFORMED', `${a.member} is not in ${group}`)
        next.groupMembers.delete(key)
        break
      }
      const problem = groupNestingProblem(next.groupMembers, group, member)
      if (problem !== null) return reject('AUTHORITY_MALFORMED', problem)
      if (line?.tied === true && isCounted(act, group)) return TIED(`who is in ${group}, which a rule counts,`)
      act.welcome(member)
      given.add(member)
      // What is so already came about as it did: whoever says it again has made nothing
      // (also where the same entry took them out before)
      const here = next.groupMembers.get(key), had = here ?? regs.groupMembers.get(key)
      if (had !== undefined && had.until === a.until) { if (here === undefined) next.groupMembers.set(key, had) } else next.groupMembers.set(key, { group, member, ...(a.until !== undefined ? { until: a.until } : {}), made: act.made })
      const wrong = subjectKind(member) === 'group' ? unfit(act, group) : null
      if (wrong !== null) return wrong
      break
    }
    case 'group': {
      const refused = act.takes(a, 'saying who fills a group')
      if (refused !== null) return refused
      const group = nameAt(a.group, a.at), filled = act.filledAt(a.filled, a.at), had = next.fills.get(group)
      if (filled === 'by hand') {
        next.fills.delete(group)
        break
      }
      if (admitting(act, a.at)?.tied === true && isCounted(act, group)) return TIED(`who is in ${group}, which a rule counts,`)
      // (said again it came about as it did)
      if (had === undefined || setOf(had.filled) !== setOf(filled)) next.fills.set(group, { filled, made: act.made })
      const wrong = unfit(act, group)
      if (wrong !== null) return wrong
      break
    }
    case 'answer_join': {
      const refused = act.takes(a, 'answering a join request')
      if (refused !== null) return refused
      const { key } = a, request = next.joinRequests.get(key), invite = request?.inviteId === undefined ? undefined : next.invites.get(request.inviteId)
      if (request === undefined) return reject('AUTHORITY_MALFORMED', 'no such join request')
      // What they get is the person's, on all their devices: their account's, or the key's if it signed in as none
      const device = deviceSubjectOf(key), subject = request.accountId !== undefined ? accountSubject(request.accountId) : device
      if (!a.yes) {
        // Else its redemption would still stand: it could ask again, or walk in once the page admits by itself, without a use of the invitation that is in force
        if (invite !== undefined) next.invites.set(request.inviteId!, { ...invite, waiting: invite.waiting.filter(who => who !== device && who !== subject) })
        next.joinRequests.delete(key)
        break
      }
      if (request.issuer !== undefined && !vouches(before, request.issuer, at)) return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'the service that said who this is has no `vouch` any more: let them sign in anew')
      const line = admitting(act, '/')
      if (request.agent !== undefined) {
        if (a.gives !== undefined) return reject('AUTHORITY_MALFORMED', 'an agent that its person made by signing in comes in with what they lend it: give it more by `power`')
        const wrong = letAgentIn(act, key, request.accountId!, request.agent, false)
        if (wrong !== null) return wrong
        asked(act, key, request)
        break
      }
      // In the place of lost devices it has what they had, and no more
      const lost = request.signIn?.lost.filter(id => next.devices.has(id) && !next.revoked.has(id)) ?? [], held = lost.flatMap(id => [...memberIndex(next).memberOf.get(deviceSubjectOf(id)) ?? []])
      if (request.signIn !== undefined && (lost.length === 0 || a.gives !== undefined)) return reject('AUTHORITY_MALFORMED', 'it takes the place of a device that is here, with what that one has')
      // By an invitation that they used before they get nothing anew, also what was taken from them since
      const had = request.inviteId !== undefined && invite?.redeemers.includes(subject) === true && namedOnPage(regs, subject)
      asked(act, key, request)
      next.joinRequests.delete(key)
      act.enrol(key)
      letIn(act, key, author)
      if (request.accountId !== undefined) {
        next.removedPeople.delete(request.accountId)
        act.bind(key, request.accountId)
        // By whoever has what the account has; else it still rests on the sign-in's word, as by `admit`
        next.settledJoins.set(key, withheld === null && act.equals(accountSubject(request.accountId)))
        if (request.issuer !== undefined) next.confirmedBy.set(key, request.issuer)
        act.setOrganizations(request.accountId, request.groups ?? [])
      }
      for (const id of lost) {
        // (the seats that it has now are its own to show)
        for (const [set] of held) if (fromOf(set) !== null) next.groupMembers.delete(groupMemberKey(set, deviceSubjectOf(id)))
        moveAll(act, deviceSubjectOf(id), act.holderOf(device))
        act.removeDevice(id)
      }
      if (a.gives !== undefined) {
        const gives: Power[] = []
        for (const said of a.gives) { const power = act.inFull(said); if ('code' in power) return power; gives.push(power) }
        const wrong = act.giveGuest(gives, subject)
        if (wrong !== null) return wrong
        if (invite !== undefined) next.invites.set(request.inviteId!, { ...invite, waiting: invite.waiting.filter(w => w !== subject), redeemers: [...new Set([...invite.redeemers, subject])] })
      } else if (!had) {
        const wrong = request.inviteId === undefined ? null : giveInvited(act, request.inviteId, subject, invite?.gives ?? request.gives ?? [])
        if (wrong !== null) return wrong
      }
      // Whom something is given is in where it is. Who is given nothing is let in at `/`, for what everybody has there, and one more device of somebody who is here is in where they are
      const here = request.accountId !== undefined && act.devicesOf(subject).length > 1 && (act.admittedAt(subject).length > 0 || next.powersOf(subject).length > 0)
      if (!here && a.gives === undefined && (had || (invite?.gives ?? request.gives) === undefined) && lost.length === 0) letInAt(act, act.holderOf(device), '/', line)
      if (request.signIn !== undefined) {
        // Their word counts here no more, though the other log's chain, as far as this one goes it, still has them among those who sign
        const { source } = request.signIn, from = next.sources.get(source)!, seat = request.seats![0]!.seen!.seat
        next.sources.set(source, { ...from, barred: { ...Object.fromEntries(lost.map(id => [id, { atMs: 0, seat, held: {}, place: key }])), ...from.barred } })
      }
      for (const m of request.seats ?? []) {
        // Nothing of what they lost here meanwhile
        const ends = request.signIn === undefined ? [NEVER] : held.flatMap(([set, until]) => (set === m.group ? [until] : []))
        if (ends.length === 0) continue
        const member = act.holderOf(device), { source } = fromOf(m.group)!
        const { until = NEVER, ...rest } = m, end = Math.min(until, Math.max(...ends))
        next.groupMembers.set(groupMemberKey(m.group, member), { ...rest, member, ...(end === NEVER ? {} : { until: end }) })
        given.add(device).add(member)
        // By this seat they are welcome again, also where they had been removed
        const from = next.sources.get(source)!
        if (from.out.includes(m.seen!.seat)) next.sources.set(source, { ...from, out: from.out.filter(seat => seat !== m.seen!.seat) })
      }
      adoptRequestName(act, key, request)
      if (request.secret !== undefined) offered.set(act.holderOf(device), request.secret)
      break
    }
    case 'join': {
      const said = a.attestation
      if (said === undefined) {
        if (next.banned.has(me)) return reject('AUTHORITY_BANNED', 'this device is banned from the log')
        if (next.revoked.has(author) || !can(before, me, 'read', PAGE, at)) {
          return reject('AUTHORITY_NOT_OPEN', 'this page is not open to anyone, or the device was removed')
        }
        // It is in already: a keyring, an agent's key or a loan's device is nobody else besides
        if (next.keyringScopes.has(author) || worksForSomebody(next, author)) return reject('AUTHORITY_AGENT', 'this key is something else here, and joins as nobody')
        // A page that requires approval holds open joins back too, as requests
        if (!next.devices.has(author) && joinWaits(next, before, me, at)) {
          queueJoinRequest(next.joinRequests, author, { requestedAtMs: nowMs })
          break
        }
        act.enrol(author)
        comesIn(act, act.holderOf(me))
        break
      }
      const body: JoinAttestationBody = {
        logId: genesis.logId,
        deviceHex: author,
        accountId: said.accountId,
        issuedAtMs: said.issuedAtMs,
        expiresAtMs: said.expiresAtMs,
        groups: said.groups ?? [],
        ...(said.inviteId !== undefined ? { inviteId: said.inviteId } : {}),
        ...(said.agent !== undefined ? { agent: said.agent } : {}),
      }
      const second = ruled[1], account = accountSubject(said.accountId)
      if (said.inviteId !== undefined && !(second?.relation === 'redeem' && second.inviteId === said.inviteId)) {
        return reject('AUTHORITY_INVITE_INVALID', 'this account was attested for an invitation: the same fact redeems it')
      }
      if (!vouches(before, said.issuerHex, at) || said.issuedAtMs - genesis.maxAttestationSkewMs > nowMs || nowMs > said.expiresAtMs) {
        return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'the attestation is not from somebody with `vouch`, or is not fresh at the authority clock')
      }
      if (!verifyJoinAttestation(said.issuerHex, body, said.signatureHex)) {
        return reject('AUTHORITY_ATTESTATION_INVALID', 'the issuer signature does not cover this device and log')
      }
      if (next.banned.has(me) || next.banned.has(account)) {
        return reject('AUTHORITY_BANNED', 'this device or account is banned from the log')
      }
      if (next.revoked.has(author)) return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'this device was removed; an admitter re-admits it')
      if (next.removedPeople.has(said.accountId) && !invitedSince(act, said.accountId)) return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'this person was removed; a new power or invitation brings them back')
      if (next.keyringScopes.has(author)) return reject('AUTHORITY_KEYRING_ACCOUNT', 'a keyring acts for no account, so it signs in as none')
      if (worksForSomebody(next, author)) return reject('AUTHORITY_AGENT', "this key is an agent's or a loan's device, and signs in as nobody else")
      if (next.agents.has(said.accountId)) return reject('AUTHORITY_AGENT', `${said.accountId} is an agent, whose key its person names (\`rekey\`)`)
      if (act.agentJoin !== undefined && !signedForItself(act, act.agentJoin, said.accountId)) return reject('AUTHORITY_ATTESTATION_INVALID', "the agent's new key did not sign this")
      act.pendingJoin = {
        device: author,
        account: said.accountId,
        issuer: said.issuerHex,
        signatureHex: said.signatureHex,
        issuedAt: said.issuedAtMs,
        expires: said.expiresAtMs,
        groups: said.groups ?? [],
      }
      break
    }
    case 'redeem': {
      const inv = next.invites.get(a.inviteId)
      if (inv === undefined) return reject('AUTHORITY_INVITE_INVALID', 'no such invite, or it was withdrawn')
      if (next.keyringScopes.has(author) || worksForSomebody(next, author)) return reject('AUTHORITY_AGENT', 'an invitation is for somebody who comes in themselves')
      // A bound invite (an email invite, say) redeems only with an attested join, earlier in
      // this fact, for its account: a forwarded link is no use to anyone else
      if (inv.accountDigest !== undefined && (act.pendingJoin === undefined || inviteAccountDigest(genesis.logId, act.pendingJoin.account) !== inv.accountDigest)) {
        return reject('AUTHORITY_INVITE_ACCOUNT', 'this invitation is for another account: sign in as the invited account')
      }
      if (next.revoked.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'this device was removed; an admitter re-admits it')
      // What it gives goes to the person: to their account, so that every device of theirs comes in by it, or to the key of somebody signed in as none
      const account = act.pendingJoin?.account ?? next.accounts.get(author)
      const who = account !== undefined ? accountSubject(account) : me
      // Whoever redeemed it before (a join sent again after its answer was lost, another device of theirs) spends nothing again
      const given = inv.redeemers.includes(who) || inv.redeemers.includes(me)
      if (who !== me && inv.waiting.includes(me)) {
        // It waited as a key and signs in now: the account waits in its place
        next.invites.set(a.inviteId, { ...inv, waiting: [...inv.waiting.filter(w => w !== me && w !== who), who] })
      } else if (!given && !inv.waiting.includes(who)) {
        // Whoever is in and has all that it gives needs no use of it
        if (account !== undefined && act.devicesOf(who).length > 0 && hasAll(act, who, inv)) break
        if (nowMs > inv.until) return reject('AUTHORITY_INVITE_EXPIRED', 'the invite expired')
        let valid: boolean
        try {
          valid = verifyMLDSA65Sync(hexToBytes(inv.publicKeyHex), inviteRedeemMessage({ logId: genesis.logId, inviteId: a.inviteId, deviceHex: author }), hexToBytes(a.signatureHex))
        } catch (error) {
          throwHostFault(error)
          valid = false
        }
        if (!valid) return reject('AUTHORITY_INVITE_INVALID', 'the invite signature does not cover this device and log')
        if (inv.uses >= inv.people) return reject('AUTHORITY_INVITE_EXHAUSTED', 'the invite has no uses left')
        next.invites.set(a.inviteId, { ...inv, uses: inv.uses + 1, waiting: [...inv.waiting, who] })
      }
      // It speaks for them only where it gives them something now: an old one, or one that waits for an answer, is no reason for what else the entry says
      const gives = (): void => { for (const subject of new Set([who, me])) evidence.push({ kind: 'invited', subject, inviteId: a.inviteId }) }
      if (act.pendingJoin !== undefined) {
        if (!given) gives()
        act.redeemed = { inviteId: a.inviteId, gives: inv.gives, given }
        break
      }
      // Once let in, it gives nothing again: what was taken away since stays away
      if (next.devices.has(author)) {
        if (given) return null
        gives()
        return giveInvited(act, a.inviteId, who, inv.gives)
      }
      // A page that requires approval keeps the redemption as a request: a forwarded invite link
      // lets no one in unseen. An admitter answers it with what the invitation gives
      if (joinWaits(next, before, me, at)) {
        queueJoinRequest(next.joinRequests, author, { inviteId: a.inviteId, gives: inv.gives, requestedAtMs: nowMs })
        break
      }
      // They are in where something is given to them, and nowhere else by that
      act.enrol(author)
      gives()
      return giveInvited(act, a.inviteId, who, inv.gives)
    }
    case 'ban': {
      if (a.banned === next.banned.has(a.subject)) break
      const named = subjectKind(a.subject) === 'account' ? a.subject.slice(5) : null
      // Banning an account stops its devices, and lifting the ban gives back what it holds
      const devices = named === null ? [principalOfSubject(a.subject)] : act.devicesOf(a.subject)
      if (a.banned) {
        const account = named ?? next.accounts.get(devices[0]!)
        if (devices.includes(creatorKey) || (account !== undefined && account === genesis.creatorAccountId)) {
          return reject('AUTHORITY_MALFORMED', "the log's creator is never banned")
        }
      }
      if (a.banned) {
        next.banned.add(a.subject)
        // Who is shut out does not come back with a keyring they set up
        if (named !== null) for (const [k, o] of [...next.keyringOwners]) if (o.accountId === named) act.removeDevice(k)
      } else next.banned.delete(a.subject)
      break
    }
    case 'withdraw':
    case 'hide': {
      const refused = act.takes(a, a.relation === 'withdraw' ? 'withdrawing facts' : 'hiding content')
      if (refused !== null) return refused
      // Who may do what comes of every entry here: a later one undoes an earlier, and none goes
      if (a.domain === AUTHORITY_DOMAIN) return reject('AUTHORITY_MALFORMED', 'nobody takes an entry out of the rules')
      if (!next.domainFinality.has(a.domain)) return reject('AUTHORITY_UNKNOWN_DOMAIN', `no domain ${a.domain}`)
      const ordered = hasOrder(next.domainFinality.get(a.domain))
      if (ordered && a.relation === 'withdraw') return reject('AUTHORITY_WITHDRAW_ORDERED', `${a.domain} has an order, and nobody takes a final fact out of it: hide its content, and undo its effect with a new fact`)
      if (!ordered && a.relation === 'hide') return reject('AUTHORITY_HIDE_UNORDERED', `${a.domain} has no order of its own: withdraw the fact`)
      const shown = new Map(a.relation === 'withdraw' ? a.requests?.map(r => [r.factId, r.shown]) : [])
      const sealed = (domainPrivacyAt(next, a.domain, nowMs)?.content ?? 'public') !== 'public'
      for (const request of shown.values()) if (sealed === (request instanceof Uint8Array)) return reject('AUTHORITY_MALFORMED', 'a withdrawn request is shown sealed in a private domain, and only there')
      for (const id of a.factIds) {
        const key = domainFactKey(a.domain, id)
        if (a.relation === 'hide') { next.hidden.set(key, a.height); continue }
        if (next.withdrawn.has(key)) continue
        next.withdrawn.set(key, nowMs)
        const request = shown.get(id)
        if (request !== undefined) next.withdrawnRequests.set(key, request)
      }
      for (const { factId, digests } of a.relation === 'withdraw' ? a.sealings ?? [] : []) for (const digest of digests) {
        next.withdrawnCopies.add(domainFactKey(a.domain, bytesToHex(copyBySealing(hexToBytes(factId), hexToBytes(digest)))))
      }
      break
    }
    case 'guardians': {
      // The keyring reads for good
      const refused = act.takes(a, 'setting recovery guardians')
      if (refused !== null) return refused
      if (byTied(act, a)) return TIED('who recovers somebody')
      if (a.guardians !== null && rightUntil(before, me, 'read', PAGE) !== NEVER) return reject('AUTHORITY_UNAUTHORIZED', 'a recovery keyring reads the page for good: setting guardians needs read for as long')
      const old = next.guardians
      // The previous keyring leaves as a removed device does (its groups need a new epoch), its requests with it
      if (old !== null) act.removeDevice(principalOf(old.keyringHex))
      next.recoveryRequests.clear()
      next.guardians = null
      if (a.guardians === null) break
      const k = principalOf(a.guardians.keyringHex)
      if (next.revoked.has(k) || next.devices.has(k)) {
        return reject('AUTHORITY_MALFORMED', 'a recovery keyring is a fresh key')
      }
      // It would be its person's second word
      const lent = a.guardians.guardians.find(g => worksForSomebody(next, principalOf(g.principalHex)))
      if (lent !== undefined) return reject('AUTHORITY_AGENT', `guardian ${lent.principalHex.slice(0, 16)} is an agent's key or a device that a loan made, which others have in reach`)
      act.enrol(k)
      const reads = act.givePower({ who: deviceSubjectOf(k), may: ['read'], at: '/' }, act.nextRow())
      if (reads !== null) return reads
      next.wrapKeys.set(k, a.guardians.keyringWrapKeyHex)
      // Guardians recover the setter's identity: its account, or (a key without one) its powers
      const accountId = next.accounts.get(author)
      next.guardians = { ...a.guardians, ...(accountId !== undefined ? { accountId } : { principalHex: author }), setAtMs: nowMs }
      break
    }
    case 'recovery_request': {
      if (next.guardians === null) return reject('AUTHORITY_RECOVERY_NOT_SET', 'this log has no recovery guardians')
      if (next.revoked.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'this device was removed; an admitter re-admits it')
      // Guardians of an account recover it onto a device signed in as that account, so other accounts'
      // devices cannot crowd its request out: one the page knows as the account, or one carrying a fresh
      // attestation of it from somebody with `vouch`
      const account = next.guardians.accountId
      if (account !== undefined) {
        const known = next.accounts.get(author) ?? next.joinRequests.get(author)?.accountId
        const t = a.attestation
        const attested = t !== undefined && vouches(before, t.issuerHex, at) &&
          t.issuedAtMs - genesis.maxAttestationSkewMs <= nowMs && nowMs <= t.expiresAtMs &&
          verifyJoinAttestation(t.issuerHex, { logId: genesis.logId, deviceHex: author, accountId: account, issuedAtMs: t.issuedAtMs, expiresAtMs: t.expiresAtMs, groups: t.groups ?? [] }, t.signatureHex)
        if (known !== account && !attested) {
          return reject('AUTHORITY_RECOVERY_ACCOUNT', 'only a device signed in as the recovered account asks its guardians')
        }
      }
      // A retry neither restarts the delay of a pending request nor drops its shares; other commitments make its numbers anew
      const pending = next.recoveryRequests.get(author)
      if (pending !== undefined) {
        if (pending.commitments.join() !== a.commitments.join()) next.recoveryRequests.set(author, { ...pending, commitments: a.commitments, numbers: {} })
        break
      }
      const queued = queueRecoveryRequest(next.recoveryRequests, author, {
        wrapKeyHex: a.wrapKeyHex, requestedAtMs: nowMs, ...(a.label !== undefined ? { label: a.label } : {}), commitments: a.commitments, numbers: {}, shares: {},
      }, next.guardians.delayMs, nowMs)
      if (!queued) return reject('AUTHORITY_RECOVERY_REQUESTS_FULL', `the log holds ${MAX_RECOVERY_REQUESTS} pending recovery requests`)
      break
    }
    case 'recovery_number': {
      const g = next.guardians, device = principalOf(a.deviceHex), guardian = principalOf(a.guardianHex)
      if (g === null) return reject('AUTHORITY_RECOVERY_NOT_SET', 'this log has no recovery guardians')
      if (!g.guardians.some(x => x.principalHex === guardian)) return reject('AUTHORITY_RECOVERY_NOT_GUARDIAN', 'the number is for no listed guardian')
      const request = next.recoveryRequests.get(device)
      if (request === undefined) return reject('AUTHORITY_RECOVERY_REQUEST_UNKNOWN', 'no pending recovery request for this device')
      if ((author !== guardian && author !== device) || guardian === device) return reject('AUTHORITY_RECOVERY_NUMBER', 'only the guardian and the device say the number between them')
      const said = Object.hasOwn(request.numbers, guardian) ? request.numbers[guardian] : undefined, opens = author === device
      if (opens && said === undefined) return reject('AUTHORITY_RECOVERY_NUMBER', 'the guardian answers before the device opens')
      const before = opens ? said!.openingHex : said?.answerHex
      if (before === a.valueHex) break
      if (before !== undefined) return reject('AUTHORITY_RECOVERY_NUMBER', 'each side says its value once')
      const number = opens ? { ...said!, openingHex: a.valueHex } : { answerHex: a.valueHex }
      next.recoveryRequests.set(device, { ...request, numbers: { ...request.numbers, [guardian]: number } })
      break
    }
    case 'recovery_share': {
      const g = next.guardians
      if (g === null) return reject('AUTHORITY_RECOVERY_NOT_SET', 'this log has no recovery guardians')
      if (!g.guardians.some(x => x.principalHex === author)) return reject('AUTHORITY_RECOVERY_NOT_GUARDIAN', 'only a listed guardian answers a recovery request')
      const request = next.recoveryRequests.get(a.principalHex)
      if (request === undefined) return reject('AUTHORITY_RECOVERY_REQUEST_UNKNOWN', 'no pending recovery request for this device')
      if (nowMs < request.requestedAtMs + g.delayMs) {
        return reject('AUTHORITY_RECOVERY_DELAY', `guardians answer a recovery request from ${request.requestedAtMs + g.delayMs} (authority time)`)
      }
      next.recoveryRequests.set(a.principalHex, { ...request, shares: { ...request.shares, [author]: a.sealedShare } })
      break
    }
    case 'cancel_recovery': {
      const request = next.recoveryRequests.get(a.principalHex)
      if (request === undefined) return reject('AUTHORITY_RECOVERY_REQUEST_UNKNOWN', 'no pending recovery request for this device')
      const account = next.guardians?.accountId
      const ofAccount = account !== undefined && isMember(genesis, regs, author, at) && (next.accounts.get(author)) === account
      if (author !== a.principalHex && !ofAccount && !act.holds('admit')) {
        return reject('AUTHORITY_UNAUTHORIZED', 'cancelling a recovery needs admit, or a device of the recovered account')
      }
      next.recoveryRequests.delete(a.principalHex)
      break
    }
    case 'recover': {
      const g = next.guardians
      if (g === null) return reject('AUTHORITY_RECOVERY_NOT_SET', 'this log has no recovery guardians')
      if (author !== g.keyringHex) return reject('AUTHORITY_UNAUTHORIZED', 'only the recovery keyring completes a recovery')
      if (g.accountId !== undefined && next.removedPeople.has(g.accountId)) return reject('AUTHORITY_UNAUTHORIZED', 'this person was removed; a new power or invitation brings them back')
      // A ban holds a person with an account by it; one without has nothing but the banned key to be known by
      if (g.principalHex !== undefined && next.banned.has(deviceSubjectOf(g.principalHex))) return reject('AUTHORITY_BANNED', 'the key that set the guardians is banned')
      const request = next.recoveryRequests.get(a.principalHex)
      if (request === undefined) return reject('AUTHORITY_RECOVERY_REQUEST_UNKNOWN', 'no pending recovery request for this device')
      if (nowMs < request.requestedAtMs + g.delayMs) return reject('AUTHORITY_RECOVERY_DELAY', 'the recovery delay has not passed')
      const shares = recoveryShareCount(g, request)
      if (shares < g.threshold) return reject('AUTHORITY_RECOVERY_BELOW_THRESHOLD', `${shares} of ${g.threshold} guardians answered`)
      if (worksForSomebody(next, a.principalHex)) return reject('AUTHORITY_AGENT', "an agent's key, or a device that a loan made, takes nobody's place")
      act.enrol(a.principalHex)
      // The recovered device takes the guarded identity: what the account has by being its,
      // and what a setter without an account had as a key moves to the new one
      if (g.accountId !== undefined && !next.accounts.has(a.principalHex)) act.bind(a.principalHex, g.accountId)
      if (next.settledJoins.has(a.principalHex)) next.settledJoins.set(a.principalHex, true)
      next.returned.set(a.principalHex, { keyringHex: author, ...(signsInAgain(before, at) ? {} : { atMs: nowMs }) })
      if (g.principalHex !== undefined) {
        const [from, to] = [act.holderOf(deviceSubjectOf(g.principalHex)), act.holderOf(deviceSubjectOf(a.principalHex))]
        if (from !== to) {
          moveAll(act, from, to)
          // What the old key lent was theirs to lend, and is theirs to end: it goes on as long as they have what it is lent from
          const old = new Set([from, deviceSubjectOf(g.principalHex)])
          for (const power of [...next.powers.values()]) if (power.lender !== undefined && old.has(power.lender)) next.setPower({ ...power, lender: to })
        }
        // The guardians stand behind the same person, who has the new key now
        next.guardians = { ...g, principalHex: principalOf(a.principalHex) }
      }
      next.wrapKeys.set(a.principalHex, request.wrapKeyHex)
      next.joinRequests.delete(a.principalHex)
      next.recoveryRequests.delete(a.principalHex)
      break
    }
    case 'remove_person': {
      const { at: place, who } = a, itself = act.holderOf(me)
      if ('account' in who) {
        const subject = accountSubject(who.account)
        // Out of the whole log: what that takes the rights module says by all that they lose
        const refused = place === '/' ? removePerson(act, who.account) : subject === itself ? null : act.need('admit', targetAt(place), `taking somebody out of ${place}`)
        if (refused !== null) return refused
        if (place !== '/' && !takeOut(act, subject, place)) return reject('AUTHORITY_MALFORMED', `${who.account} is not in at ${place} or below it`)
        break
      }
      const [name, seat] = who.seat, source = next.sources.get(name), theirs = new Set([...next.groupMembers.values()].filter(m => m.seen?.seat === seat && fromOf(m.group)!.source === name).map(m => m.member))
      if (source === undefined || source.out.includes(seat) || !isAtOrBelow(placeOfNamed(name).at, place)) return reject('AUTHORITY_MALFORMED', `nobody is in at ${place} by seat ${seat} of ${name}`)
      const refused = act.need('admit', targetAt(place), 'removing a person')
      if (refused !== null) return refused
      for (const member of theirs) {
        if (place !== '/') takeOut(act, member, place)
        else if (subjectKind(member) !== 'account') act.removeDevice(principalOfSubject(member))
        else { const wrong = removePerson(act, member.slice('acct:'.length)); if (wrong !== null) return wrong }
      }
      bar(act, name, seat)
      break
    }
    case 'refresh': {
      if (!isJoined(next, author)) return reject('AUTHORITY_UNAUTHORIZED', 'only members write seats anew')
      for (const who of a.people.length > 0 ? a.people.map(subject => act.holderOf(subject)) : [act.holderOf(me)]) again.add(who)
      // Nobody needs that but to show a seat elsewhere
      next.askedMs = nowMs
      break
    }
    case 'stands': case 'present': {
      const policy = settlementOf(domainFinalityAt(next, AUTHORITY_DOMAIN, nowMs) ?? { policy: 'none' }), { from, callMs, standsMs, fixedMs } = nextCall(VOTING_PERIODS, nowMs), { periodMs } = VOTING_PERIODS
      if (policy === null || policy.oneLiarIn === null) return reject('AUTHORITY_MALFORMED', 'whoever is named here votes')
      if (a.relation === 'stands') {
        const person = validatesFor(genesis, next, author, PAGE, nowMs)
        if (person === null) return reject('AUTHORITY_UNAUTHORIZED', 'whoever may validate says so, with a device of an account')
        const after = afterStanding(next.validators, author, person, a, nowMs < standsMs ? from : from + periodMs, periodMs)
        if (typeof after === 'string') return reject('AUTHORITY_STANDS', after)
        next.validators = after
        break
      }
      if (a.from !== from || nowMs < callMs + ANSWER_MS || nowMs > fixedMs) return reject('AUTHORITY_PRESENT', 'who votes in the next period is settled between the call and the time that fixes it')
      const now = votersFrom(next, policy, nowMs)
      if (!now.groups[0]!.includes(author) || !capable(genesis, next, author, 'anchor', PAGE, nowMs)) return reject('AUTHORITY_UNAUTHORIZED', 'whoever votes now says who votes next')
      const after = afterPresence(next.validators, now, a, (key, person) => validatesFor(genesis, next, key, PAGE, nowMs) === person, rulesOf(policy))
      if (typeof after === 'string') return reject('AUTHORITY_PRESENT', after)
      next.validators = after
      break
    }
    case 'seat_secret': {
      const who = act.holderOf(me)
      if (!liveDevices(seatSide(next), who).includes(me)) return reject('AUTHORITY_UNAUTHORIZED', 'only a device on the page has a seat')
      // What was done once stays done: nobody gives a seat another lasting secret, whatever they may do on the page
      if (secrets.has(who) || (next.seats.get(who)?.lasting === undefined) !== (a.lastingHex !== null)) {
        return reject('AUTHORITY_SEAT_SECRET', "a seat's lasting secret comes with its first, and with no other")
      }
      secrets.set(who, digestsOf(a))
      break
    }
    case 'new_seat': {
      if (act.holderOf(me) === a.person || accountSubject(next.accounts.get(author) ?? next.keyringOwners.get(author)?.accountId ?? '') === a.person) return reject('AUTHORITY_UNAUTHORIZED', 'somebody else gives a person a new seat')
      const devices = liveDevices(seatSide(next), a.person)
      if (devices.length === 0 || !next.seats.has(a.person)) return reject('AUTHORITY_MALFORMED', `${a.person} has no seat on this page`)
      const refused = act.need('admit', PAGE, 'giving a new seat')
      if (refused !== null) return refused
      if (![a.person, ...devices].every(who => act.equals(who))) return reject('AUTHORITY_UNAUTHORIZED', `giving ${a.person} a new seat needs all that they have`)
      anew.add(a.person)
      break
    }
    case 'display_name': {
      if (!isJoined(next, author)) return reject('AUTHORITY_UNAUTHORIZED', 'only somebody of this log names themselves')
      const key = displayNameKey(author, next.accounts.get(author))
      if (a.displayName === null) next.displayNames.delete(key)
      else next.displayNames.set(key, a.displayName)
      break
    }
    default: return void (a.relation satisfies Exclude<Said['relation'], IdentitySaid>)
  }
  return null
}
