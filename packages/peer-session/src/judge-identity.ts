/** Who is who: keys, accounts, keyrings, jobs, people coming in and going, recovery, seats and names. One of the four judges of what an entry of the authority says (`authority-fold.ts`). */
import { accountSubject, directGrant, fromOf, isOwnCohort, MAX_GROUP_DEPTH, NEVER, PAGE, subjectKind } from '@chronolog/authority'
import { AUTHORITY_DOMAIN, bytesToHex, hexToBytes, principalOf, type KeyHex, type PrincipalId } from '@chronolog/canonical'
import { throwHostFault, verifyMLDSA65Sync } from '@chronolog/crypto'
import { copyBySealing } from '@chronolog/kernel'
import type { Acting } from './authority-acting.js'
import { AGENT_ACCOUNT, approvedAccount, capable, entersNamed, isJoined, isMember, namedOnPage, rulesOf, validatesFor, votersFrom, wrongGrant } from './authority-asked.js'
import { acceptMessage, inviteRedeemMessage, issuerKey, joinWaits, signsInAgain, trusting, verifyJoinAttestation } from './authority-credentials.js'
import { workerOf } from './authority-members.js'
import {
  cameInThrough, displayNameKey, domainFactKey, domainFinalityAt, domainPrivacyAt, grantKey, groupMemberKey, inviteAccountDigest, MAX_RECOVERY_REQUESTS,
  memberIndex, queueJoinRequest, queueRecoveryRequest, recoveryShareCount, reject, seatSide, type AuthorityRejected, type GroupMemberRegister,
  type JoinRequest,
} from './authority-registers.js'
import type { Said } from './authority-relations.js'
import { can, rightUntil } from './authority-rights.js'
import { liveDevices, type SeatDigests } from './authority-seats.js'
import type { JoinAttestationBody, KeyLimit } from './authority-statements.js'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import { hasOrder } from './domain-records.js'
import { settlementOf } from './log-anchors.js'
import { afterPresence, afterStanding } from './member-draw.js'
import { ANSWER_MS, nextCall, VOTING_PERIODS } from './periods.js'

/** Keys that may work for one person at once, jobs of one log at once (each stands in the rows of its audiences), and keys that wait for one person's jobs. */
const MAX_KEYS_FOR_A_PERSON = 64, MAX_JOBS = 128, MAX_ACCEPTED = 20
const acceptedBy = (job: string, person: string): string => `${job}\u0000${person}`

export const digestsOf = (a: { readonly changingHex: string; readonly lastingHex: string | null }): SeatDigests =>
  ({ changing: hexToBytes(a.changingHex), ...(a.lastingHex !== null ? { lasting: hexToBytes(a.lastingHex) } : {}) })

/** Whether adding `member` to `group` would close a cycle or nest groups deeper than `MAX_GROUP_DEPTH`. */
function groupNestingProblem(members: ReadonlyMap<string, GroupMemberRegister>, group: string, member: string): string | null {
  if (subjectKind(member) !== 'group') return null
  const inner = new Map<string, string[]>()
  for (const m of members.values()) if (subjectKind(m.member) === 'group') inner.set(m.group, [...(inner.get(m.group) ?? []), m.member])
  inner.set(group, [...(inner.get(group) ?? []), member])
  // Depth below `group` and above it: a path longer than the bound, or one back to itself, is refused
  const down = (g: string, seen: ReadonlySet<string>): number => {
    if (seen.has(g)) return Infinity
    let d = 0
    for (const m of inner.get(g) ?? []) d = Math.max(d, 1 + down(m, new Set([...seen, g])))
    return d
  }
  const outer = new Map<string, string[]>()
  for (const [g, ms] of inner) for (const m of ms) outer.set(m, [...(outer.get(m) ?? []), g])
  const up = (g: string, seen: ReadonlySet<string>): number => {
    if (seen.has(g)) return Infinity
    let d = 0
    for (const o of outer.get(g) ?? []) d = Math.max(d, 1 + up(o, new Set([...seen, g])))
    return d
  }
  const depth = down(group, new Set()) + up(group, new Set())
  if (!Number.isFinite(depth)) return `${member} in ${group} closes a cycle of groups`
  return depth > MAX_GROUP_DEPTH ? `groups nest at most ${MAX_GROUP_DEPTH} deep` : null
}

/** Let `key` in to work for `person`, once whoever does it may. */
function letWork(act: Acting, key: PrincipalId, person: string, page: string | undefined): AuthorityRejected | null {
  if (act.next.worksFor.has(accountSubject(person)) || AGENT_ACCOUNT.test(person)) return reject('AUTHORITY_WORKS_FOR', 'a key works for a person, and not for a job')
  const theirs = [...memberIndex(act.next).workers.get(accountSubject(person))?.keys() ?? []].filter(w => w.startsWith('pid:') && !act.next.revoked.has(principalOfSubject(w)))
  if (theirs.length >= MAX_KEYS_FOR_A_PERSON) return reject('AUTHORITY_WORKS_FOR', `at most ${MAX_KEYS_FOR_A_PERSON} keys work for one person: take one back first`)
  act.enrol(key)
  act.lent.add(deviceSubjectOf(key))
  act.next.worksFor.set(deviceSubjectOf(key), { person, by: act.author, ...(page !== undefined ? { page } : {}) })
  return null
}
/** Give a job its one key: the one before is out. */
function seat(act: Acting, job: string, keyHex: KeyHex): AuthorityRejected | null {
  const key = principalOf(keyHex)
  if (act.met(key) || act.next.joinRequests.has(key)) return reject('AUTHORITY_WORKS_FOR', 'a job takes a key that this log has not met before')
  for (const old of act.devicesOf(accountSubject(job))) act.removeDevice(old)
  act.enrol(key)
  act.seated.add(key)
  act.next.accounts.set(key, job)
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
  const atMs = keyring !== undefined && !asKeyring && !signsInAgain(act.genesis, act.next) ? act.nowMs : own?.atMs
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
  return invite !== undefined && invite.madeAtMs > act.next.removedPeople.get(account)!
}
/** `who` (an account or, signed in as none, a device) has the role of invitation `inviteId`: they redeemed it and wait no longer. */
export function giveInvited(act: Acting, inviteId: string, who: string, role: string): void {
  act.putGrant(who, role, PAGE)
  const inv = act.next.invites.get(inviteId)
  if (inv === undefined) return
  act.next.invites.set(inviteId, { ...inv, waiting: inv.waiting.filter(w => w !== who), redeemers: inv.redeemers.includes(who) ? inv.redeemers : [...inv.redeemers, who] })
}
/** Let in a key with the limit its person's sign-in gave it. What works for somebody never has more than they have. */
export function letLimited(act: Acting, key: PrincipalId, person: string, limit: KeyLimit): AuthorityRejected | null {
  for (const { role, target } of limit.grants) {
    const wrong = wrongGrant(act.next, { subject: deviceSubjectOf(key), role, target })
    if (wrong !== null) return wrong
  }
  act.next.joinRequests.delete(key)
  const full = letWork(act, key, person, limit.page)
  if (full !== null) return full
  for (const { role, target, untilMs } of limit.grants) act.putGrant(deviceSubjectOf(key), role, target, untilMs)
  return null
}
/** Take a person off the page with all they have here. */
function removePerson(act: Acting, accountId: string): AuthorityRejected | null {
  const who = accountSubject(accountId)
  if (accountId === act.genesis.creatorAccountId || act.next.accounts.get(act.creatorKey) === accountId) return reject('AUTHORITY_UNAUTHORIZED', 'nobody removes the person who made the page')
  const devices = act.devicesOf(who)
  if (devices.length === 0 && (memberIndex(act.next).memberOf.get(who) ?? []).length === 0 && (!act.next.worksFor.has(who) || act.next.removedPeople.has(accountId))) return reject('AUTHORITY_MALFORMED', `${accountId} is not on this page`)
  barSeats(act, who)
  for (const d of devices) act.removeDevice(d)
  // What works for them ends: a key for good, and a job rests until somebody else answers for it
  for (const subject of [...memberIndex(act.next).workers.get(who)?.keys() ?? []]) for (const d of subject.startsWith('pid:') ? [principalOfSubject(subject)] : act.devicesOf(subject)) if (!act.next.revoked.has(d)) act.removeDevice(d)
  for (const key of [...act.next.acceptedKeys.keys()]) if (key.split('\u0000').includes(accountId)) act.next.acceptedKeys.delete(key)
  for (const [keyring, o] of [...act.next.keyringOwners]) if (o.accountId === accountId) act.removeDevice(keyring)
  act.takeAll(who)
  for (const [device, q] of [...act.next.joinRequests]) if (q.accountId === accountId) act.next.joinRequests.delete(device)
  act.next.joinGroups.delete(accountId)
  act.next.displayNames.delete(accountSubject(accountId))
  act.next.removedPeople.set(accountId, act.nowMs)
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
  | 'admit' | 'responsible' | 'accept' | 'revoke_device' | 'revoke_keyring' | 'group_member' | 'decline_join' | 'approve_join' | 'join' | 'open_join'
  | 'redeem' | 'ban' | 'withdraw' | 'hide' | 'guardians' | 'recovery_request' | 'recovery_number' | 'recovery_share' | 'cancel_recovery' | 'recover'
  | 'remove_person' | 'refresh' | 'stands' | 'present' | 'seat_secret' | 'new_seat' | 'display_name'

/** Who is who: keys, accounts, keyrings, jobs, people coming in and going, recovery, seats and names: why `a` can't be, null once it is done, and undefined for a statement of another judge. */
export function judgeIdentity(act: Acting, a: Said): AuthorityRejected | null | undefined {
  const { entry, nowMs, author, at, before, next, creatorKey, evidence, withheld, genesis, heirs, given, regs, offered, me, ruled, again, secrets, anew } = act
  switch (a.relation) {
    case 'admit': {
      if (a.principalHex === creatorKey && author !== creatorKey) {
        return reject('AUTHORITY_UNAUTHORIZED', 'only the creator changes the creator key')
      }
      if (act.isKeyring(a.principalHex)) return reject('AUTHORITY_RECOVERY_KEYRING', 'only guardians change the recovery keyring')
      if (a.hostKeyHex !== undefined) next.hostKeys.set(a.principalHex, a.hostKeyHex as KeyHex)
      if (a.worksFor !== undefined) {
        if (act.met(a.principalHex) || next.joinRequests.has(a.principalHex)) return reject('AUTHORITY_WORKS_FOR', 'a key that works for somebody is new here: this log has met this one')
        const full = letWork(act, a.principalHex, a.worksFor, a.page)
        if (full !== null) return full
        break
      }
      // A person's own confirmed key says of a device that signed in as them that it is theirs. That lets nobody in, so it takes no right to
      if (a.accountId !== undefined && next.settledJoins.get(a.principalHex) === false && next.accounts.get(a.principalHex) === a.accountId &&
        (a.accountId === act.ownerOf(author) || (author in next.signers.proofs && can(before, accountSubject(a.accountId), 'govern', PAGE, at)))) {
        next.settledJoins.set(a.principalHex, true)
        evidence.push({ kind: 'vouched', device: a.principalHex, account: a.accountId })
        break
      }
      const refused = act.letting(a.principalHex, 'admitting a key')
      if (refused !== null) return refused
      if (a.keyringScope !== undefined && a.hostHeld !== false && a.principalHex in next.signers.proofs) return reject('SIGNERS_BY_STEP', "one of the owner's proofs is no key that the service has too")
      const removed = next.revoked.has(a.principalHex)
      const requested = next.joinRequests.get(a.principalHex)?.accountId
      const verified = (entersNamed(next) ? requested : undefined) ??
        (removed ? undefined : next.accounts.get(a.principalHex))
      // A keyring acts for no account: it inherits nothing, so a key never is both
      const scope = next.keyringScopes.get(a.principalHex)
      // `keyring:` names no account: a keyring is admitted under its scope (`keyringScope`)
      if (a.accountId?.startsWith('keyring:') === true) {
        return reject('AUTHORITY_KEYRING_ACCOUNT', `a keyring is admitted with keyringScope ${a.accountId.slice('keyring:'.length)}, not as account ${a.accountId}`)
      }
      if (a.keyringScope !== undefined && (a.accountId !== undefined || requested !== undefined || verified !== undefined)) {
        return reject('AUTHORITY_KEYRING_ACCOUNT', 'a keyring acts for no account, and this key acts for one')
      }
      if (a.accountId !== undefined && scope !== undefined) {
        return reject('AUTHORITY_KEYRING_ACCOUNT', 'this key is a keyring, which acts for no account')
      }
      if (a.accountId !== undefined && (next.removedPeople.has(a.accountId) || next.banned.has(accountSubject(a.accountId)))) {
        return reject('AUTHORITY_UNAUTHORIZED', `${a.accountId} was removed or banned: give them something here first`)
      }
      if (a.keyringScope !== undefined && scope !== undefined && scope !== a.keyringScope) {
        return reject('AUTHORITY_KEYRING_SCOPE', `this keyring serves ${scope}: remove it before giving it another scope`)
      }
      const request = next.joinRequests.get(a.principalHex)
      if (request !== undefined) asked(act, a.principalHex, request, a.accountId)
      if (removed || request !== undefined || !next.devices.has(a.principalHex)) letIn(act, a.principalHex, author, a.keyringScope !== undefined || scope !== undefined)
      act.enrol(a.principalHex)
      next.revoked.delete(a.principalHex)
      if (request?.issuer !== undefined) next.confirmedBy.set(a.principalHex, request.issuer)
      next.joinRequests.delete(a.principalHex)
      if (a.accountId !== undefined) {
        // Approved by somebody who holds what the account holds; else it still rests on the sign-in's word
        const approved = (!removed && approvedAccount(next, a.principalHex) === a.accountId) || (withheld === null && act.equals(accountSubject(a.accountId)))
        // Bound to another account than it signed in as, it is no longer the service's to vouch for
        if (!approved || (next.settledJoins.has(a.principalHex) && next.accounts.get(a.principalHex) === a.accountId)) next.settledJoins.set(a.principalHex, approved)
        else next.settledJoins.delete(a.principalHex)
        act.bind(a.principalHex, a.accountId)
      } else if (removed) {
        // Re-admitted as it was: it keeps its account only when the admitter dominates that
        // account (as binding it anew would need), else it comes back a bare key
        const prior = next.accounts.get(a.principalHex)
        if (prior !== undefined && !act.equals(accountSubject(prior), true)) next.accounts.delete(a.principalHex)
      }
      if (a.keyringScope !== undefined) {
        next.keyringScopes.set(a.principalHex, a.keyringScope)
        next.removedKeyrings.delete(a.principalHex)
        // It is its enroller's; one that is nobody's may be enrolled again by somebody the page approved
        if (next.keyringOwners.get(a.principalHex)?.accountId === undefined) {
          const accountId = approvedAccount(next, author) ?? next.keyringOwners.get(author)?.accountId
          next.keyringOwners.set(a.principalHex, { ...(accountId !== undefined ? { accountId } : {}), ...(a.hostHeld === false && withheld === null ? { hostHeld: false } : {}), principalHex: author, atMs: nowMs })
        }
        if (entry.along.some(id => bytesToHex(id) === a.principalHex)) act.agrees(a.principalHex)
      }
      adoptRequestName(act, a.principalHex, request)
      break
    }
    case 'responsible': {
      const job = accountSubject(a.job), had = next.worksFor.get(job)
      if (had === undefined) {
        if ((memberIndex(next).devices.get(job)?.size ?? 0) > 0 || next.seats.has(job) || (memberIndex(next).memberOf.get(job) ?? []).length > 0 || a.job === genesis.creatorAccountId) return reject('AUTHORITY_WORKS_FOR', `${a.job} is somebody here already, and no job`)
        if ([...next.worksFor.keys()].filter(s => s.startsWith('acct:') && !next.removedPeople.has(s.slice(5))).length >= MAX_JOBS) return reject('AUTHORITY_WORKS_FOR', `a log has at most ${MAX_JOBS} jobs: end one first`)
      }
      if (next.removedPeople.has(a.job)) return reject('AUTHORITY_WORKS_FOR', `${a.job} has ended for good`)
      if (a.person !== undefined) {
        const person = accountSubject(a.person)
        if (next.worksFor.has(person) || AGENT_ACCOUNT.test(a.person)) return reject('AUTHORITY_WORKS_FOR', 'a person answers for a job, and never another job')
        if (next.removedPeople.has(a.person) || next.banned.has(person)) return reject('AUTHORITY_UNAUTHORIZED', 'this person was removed or banned')
      }
      if (had === undefined || had.person !== a.person) {
        for (const old of act.devicesOf(job)) act.removeDevice(old)
        next.worksFor.set(job, a.person !== undefined ? { person: a.person } : {})
      }
      const waits = a.person === undefined ? undefined : next.acceptedKeys.get(acceptedBy(a.job, a.person))
      if (waits !== undefined) {
        next.acceptedKeys.delete(acceptedBy(a.job, a.person!))
        const unseated = seat(act, a.job, waits)
        if (unseated !== null) return unseated
      }
      break
    }
    case 'accept': {
      const person = act.accountOfAuthor(), job = accountSubject(a.job)
      if (person === undefined || next.worksFor.has(accountSubject(person)) || !act.holds('read')) return reject('AUTHORITY_UNAUTHORIZED', 'a person who is a member answers for a job, with a device of theirs')
      if (next.removedPeople.has(a.job)) return reject('AUTHORITY_WORKS_FOR', `${a.job} has ended for good`)
      if (!verifyMLDSA65Sync(hexToBytes(a.keyHex), acceptMessage(genesis.logId, a.job, person, a.keyHex), hexToBytes(a.signatureHex))) return reject('AUTHORITY_ATTESTATION_INVALID', "the job's new key did not sign this")
      if (act.met(principalOf(a.keyHex))) return reject('AUTHORITY_WORKS_FOR', 'a job takes a key that this log has not met before')
      // Where each device is approved, whoever may do that says so with `responsible`
      if (next.worksFor.get(job)?.person === person && (entersNamed(next) || act.holds('admit'))) {
        const unseated = seat(act, a.job, a.keyHex as KeyHex)
        if (unseated !== null) return unseated
        break
      }
      const mine = [...next.acceptedKeys.keys()].filter(k => k.endsWith(`\u0000${person}`))
      if (mine.length >= MAX_ACCEPTED && !mine.includes(acceptedBy(a.job, person))) return reject('AUTHORITY_WORKS_FOR', `at most ${MAX_ACCEPTED} jobs wait for one person`)
      next.acceptedKeys.set(acceptedBy(a.job, person), a.keyHex as KeyHex)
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
      const member = act.holderOf(a.member)
      const key = groupMemberKey(a.group, member)
      if (a.remove === true) {
        if (!next.groupMembers.has(key)) return reject('AUTHORITY_MALFORMED', `${a.member} is not in ${a.group}`)
        next.groupMembers.delete(key)
        break
      }
      const problem = groupNestingProblem(next.groupMembers, a.group, a.member)
      if (problem !== null) return reject('AUTHORITY_MALFORMED', problem)
      act.welcome(member)
      given.add(member)
      next.groupMembers.set(key, { group: a.group, member, ...(a.untilMs !== undefined ? { untilMs: a.untilMs } : {}) })
      break
    }
    case 'decline_join': {
      const refused = act.takes(a, 'declining a join request')
      if (refused !== null) return refused
      const asked = next.joinRequests.get(a.principalHex), invite = asked?.inviteId === undefined ? undefined : next.invites.get(asked.inviteId)
      if (invite !== undefined) {
        // Else its redemption would still stand: it could ask again, or walk in once the page admits by itself, without a use of the invitation that is in force
        const left = new Set([deviceSubjectOf(a.principalHex), ...(asked!.accountId === undefined ? [] : [accountSubject(asked!.accountId)])])
        next.invites.set(asked!.inviteId!, { ...invite, waiting: invite.waiting.filter(who => !left.has(who)) })
      }
      next.joinRequests.delete(a.principalHex)
      break
    }
    case 'approve_join': {
      const request = next.joinRequests.get(a.principalHex)
      if (request === undefined) return reject('AUTHORITY_MALFORMED', 'no such join request')
      if (request.limit !== undefined) {
        if (a.role !== undefined) return reject('AUTHORITY_MALFORMED', 'a key that works for somebody is let in with what it asked for')
        const refused = act.takes(a, 'approving a join') ?? letLimited(act, a.principalHex, request.accountId!, request.limit)
        if (refused !== null) return refused
        asked(act, a.principalHex, request)
        adoptRequestName(act, a.principalHex, request)
        break
      }
      // The role is the person's, on all their devices: their account's, or the key's if it signed in as none
      const device = deviceSubjectOf(a.principalHex)
      const subject = request.accountId !== undefined ? accountSubject(request.accountId) : device
      // An account that has a role here keeps it: another device of a reader does not make it what newcomers are by default
      const named = namedOnPage(regs, subject)
      const had = request.inviteId !== undefined && next.invites.get(request.inviteId)?.redeemers.includes(subject) === true
      // In the place of lost devices it has what they had, and no more
      const lost = request.signIn?.lost.filter(id => next.devices.has(id) && !next.revoked.has(id)) ?? [], held = lost.flatMap(id => [...memberIndex(next).memberOf.get(deviceSubjectOf(id)) ?? []])
      if (request.signIn !== undefined && (lost.length === 0 || a.role !== undefined)) return reject('AUTHORITY_MALFORMED', 'it takes the place of a device that is here, with what that one has')
      const role = request.signIn !== undefined ? undefined : a.role ?? (named && had ? undefined : request.role) ?? (named ? undefined : next.defaultRole ?? undefined)
      if (role === undefined && request.accountId === undefined && request.seats === undefined) return reject('AUTHORITY_MALFORMED', 'approving a key that signed in as no account names a role')
      const refused = act.takes(a, 'approving a join') ?? (role === undefined ? null : wrongGrant(next, { subject, role, target: PAGE }))
      if (refused !== null) return refused
      asked(act, a.principalHex, request)
      next.joinRequests.delete(a.principalHex)
      act.enrol(a.principalHex)
      letIn(act, a.principalHex, author)
      if (request.accountId !== undefined) {
        next.removedPeople.delete(request.accountId)
        act.bind(a.principalHex, request.accountId)
        next.settledJoins.set(a.principalHex, withheld === null)
        if (request.issuer !== undefined) next.confirmedBy.set(a.principalHex, request.issuer)
        act.setOrganizations(request.accountId, request.groups ?? [])
      }
      if (role !== undefined && request.inviteId !== undefined) giveInvited(act, request.inviteId, subject, role)
      else if (role !== undefined) act.putGrant(subject, role, PAGE)
      for (const id of lost) act.removeDevice(id)
      for (const [set, until] of held) {
        const grant = directGrant(set), key = groupMemberKey(set, device), had = grant === null ? next.groupMembers.get(key) : next.grants.get(grantKey(device, grant.role, grant.target))
        const ends = Math.max(until, had === undefined ? 0 : had.untilMs ?? NEVER), untilMs = ends === NEVER ? undefined : ends
        if (grant !== null) act.putGrant(device, grant.role, grant.target, untilMs)
        else if (fromOf(set) === null && !isOwnCohort(set)) next.groupMembers.set(key, { group: set, member: device, ...(untilMs === undefined ? {} : { untilMs }) })
      }
      if (request.signIn !== undefined) {
        // Their word counts here no more, though the other log's chain, as far as this one goes it, still has them among those who sign
        const { source } = request.signIn, from = next.sources.get(source)!, seat = request.seats![0]!.seen!.seat
        next.sources.set(source, { ...from, barred: { ...Object.fromEntries(lost.map(id => [id, { atMs: 0, seat, held: {}, place: a.principalHex }])), ...from.barred } })
      }
      for (const m of request.seats ?? []) {
        // Nothing of what they lost here meanwhile
        const ends = request.signIn === undefined ? [NEVER] : held.flatMap(([set, until]) => (set === m.group ? [until] : []))
        if (ends.length === 0) continue
        const member = act.holderOf(device), key = groupMemberKey(m.group, member), { source } = fromOf(m.group)!
        const { untilMs = NEVER, ...rest } = m, until = Math.min(untilMs, Math.max(...ends))
        next.groupMembers.set(key, { ...rest, member, ...(until === NEVER ? {} : { untilMs: until }) })
        given.add(device).add(member)
        // By this seat they are welcome again, also where they had been removed
        const from = next.sources.get(source)!
        if (from.out.includes(m.seen!.seat)) next.sources.set(source, { ...from, out: from.out.filter(seat => seat !== m.seen!.seat) })
      }
      adoptRequestName(act, a.principalHex, request)
      if (request.secret !== undefined) offered.set(act.holderOf(device), request.secret)
      break
    }
    case 'join': {
      const body: JoinAttestationBody = {
        logId: genesis.logId,
        deviceHex: author,
        accountId: a.accountId,
        issuedAtMs: a.issuedAtMs,
        expiresAtMs: a.expiresAtMs,
        groups: a.groups ?? [],
        ...(a.inviteId !== undefined ? { inviteId: a.inviteId } : {}),
        ...(a.limit !== undefined ? { limit: a.limit } : {}),
      }
      const second = ruled[1]
      if (a.inviteId !== undefined && !(second?.relation === 'redeem' && second.inviteId === a.inviteId)) {
        return reject('AUTHORITY_INVITE_INVALID', 'this account was attested for an invitation: the same fact redeems it')
      }
      const issuer = issuerKey(trusting(genesis, next), a.issuerHex)
      if (issuer === undefined || a.issuedAtMs - genesis.maxAttestationSkewMs > nowMs || nowMs > a.expiresAtMs) {
        return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'the attestation is not from a trusted issuer, or is not fresh at the authority clock')
      }
      if (!verifyJoinAttestation(issuer, body, a.signatureHex)) {
        return reject('AUTHORITY_ATTESTATION_INVALID', 'the issuer signature does not cover this device and log')
      }
      if (next.banned.has(me) || next.banned.has(accountSubject(a.accountId))) {
        return reject('AUTHORITY_BANNED', 'this device or account is banned from the log')
      }
      if (next.revoked.has(author)) return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'this device was removed; an admitter re-admits it')
      if (next.removedPeople.has(a.accountId) && !invitedSince(act, a.accountId)) return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'this person was removed; a new grant or invitation brings them back')
      if (next.keyringScopes.has(author)) return reject('AUTHORITY_KEYRING_ACCOUNT', 'a keyring acts for no account, so it signs in as none')
      act.pendingJoin = {
        device: author,
        account: a.accountId,
        issuer: a.issuerHex,
        signatureHex: a.signatureHex,
        issuedAt: a.issuedAtMs,
        expires: a.expiresAtMs,
        groups: a.groups ?? [],
        ...(a.limit !== undefined ? { limit: a.limit } : {}),
      }
      break
    }
    case 'open_join': {
      if (next.banned.has(me)) return reject('AUTHORITY_BANNED', 'this device is banned from the log')
      if (next.revoked.has(author) || !can(before, me, 'read', PAGE, at)) {
        return reject('AUTHORITY_OPEN_ROLE_REJECTED', 'this page is not open to anyone, or the device was removed')
      }
      // A page that requires approval holds open joins back too, as requests
      if (!next.devices.has(author) && joinWaits(next, before, me, at)) {
        queueJoinRequest(next.joinRequests, author, { requestedAtMs: nowMs })
        break
      }
      act.enrol(author)
      break
    }
    case 'redeem': {
      const inv = next.invites.get(a.inviteId)
      if (inv === undefined || inv.revoked) return reject('AUTHORITY_INVITE_INVALID', 'no such invite, or it was withdrawn')
      // A bound invite (an email invite, say) redeems only with an attested join, earlier in
      // this fact, for its account: a forwarded link is no use to anyone else
      if (inv.accountDigest !== undefined && (act.pendingJoin === undefined || inviteAccountDigest(genesis.logId, act.pendingJoin.account) !== inv.accountDigest)) {
        return reject('AUTHORITY_INVITE_ACCOUNT', 'this invitation is for another account: sign in as the invited account')
      }
      if (next.revoked.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'this device was removed; an admitter re-admits it')
      // The role goes to the person: to their account, so that every device of theirs comes in by it, or to the key of somebody signed in as none
      const account = act.pendingJoin?.account ?? next.accounts.get(author)
      const who = account !== undefined ? accountSubject(account) : me
      // Whoever redeemed it before (a join sent again after its answer was lost, another device of theirs) spends nothing again
      const given = inv.redeemers.includes(who) || inv.redeemers.includes(me)
      if (who !== me && inv.waiting.includes(me)) {
        // It waited as a key and signs in now: the account waits in its place
        next.invites.set(a.inviteId, { ...inv, waiting: [...inv.waiting.filter(w => w !== me && w !== who), who] })
      } else if (!given && !inv.waiting.includes(who)) {
        // An invitation gives and never takes: whoever is in and has all that its role has stays what they are
        if (account !== undefined && act.devicesOf(who).length > 0 && next.roleDefs.get(inv.role)?.caps.every(cap => can(before, who, cap, PAGE, at)) === true) break
        if (nowMs > inv.expiresAtMs) return reject('AUTHORITY_INVITE_EXPIRED', 'the invite expired')
        let valid: boolean
        try {
          valid = verifyMLDSA65Sync(hexToBytes(inv.publicKeyHex), inviteRedeemMessage({ logId: genesis.logId, inviteId: a.inviteId, deviceHex: author }), hexToBytes(a.signatureHex))
        } catch (error) {
          throwHostFault(error)
          valid = false
        }
        if (!valid) return reject('AUTHORITY_INVITE_INVALID', 'the invite signature does not cover this device and log')
        if (inv.uses >= inv.maxUses) return reject('AUTHORITY_INVITE_EXHAUSTED', 'the invite has no uses left')
        next.invites.set(a.inviteId, { ...inv, uses: inv.uses + 1, waiting: [...inv.waiting, who] })
      }
      for (const subject of new Set([who, me])) evidence.push({ kind: 'invited', subject, inviteId: a.inviteId })
      if (act.pendingJoin !== undefined) {
        act.redeemed = { inviteId: a.inviteId, role: inv.role, given }
        break
      }
      // Once let in, it gives nothing again: a role taken away since stays away (a redemption is no standing grant)
      if (next.devices.has(author)) {
        if (!given) giveInvited(act, a.inviteId, who, inv.role)
        break
      }
      // A page that requires approval keeps the redemption as a request: a forwarded invite link
      // lets no one in unseen. An admitter approves it with the invite's role
      if (joinWaits(next, before, me, at)) {
        queueJoinRequest(next.joinRequests, author, { inviteId: a.inviteId, role: inv.role, requestedAtMs: nowMs })
        break
      }
      act.enrol(author)
      giveInvited(act, a.inviteId, who, inv.role)
      break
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
      const lent = a.guardians.guardians.find(g => workerOf(next, principalOf(g.principalHex)) !== undefined)
      if (lent !== undefined) return reject('AUTHORITY_WORKS_FOR', `guardian ${lent.principalHex.slice(0, 16)} works for somebody`)
      act.enrol(k)
      act.putGrant(deviceSubjectOf(k), 'reader', PAGE)
      next.wrapKeys.set(k, a.guardians.keyringWrapKeyHex)
      // Guardians recover the setter's identity: its account, or (a key without one) its grants
      const accountId = next.accounts.get(author)
      next.guardians = { ...a.guardians, ...(accountId !== undefined ? { accountId } : { principalHex: author }), setAtMs: nowMs }
      break
    }
    case 'recovery_request': {
      if (next.guardians === null) return reject('AUTHORITY_RECOVERY_NOT_SET', 'this log has no recovery guardians')
      if (next.revoked.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'this device was removed; an admitter re-admits it')
      // Guardians of an account recover it onto a device signed in as that account, so other accounts'
      // devices cannot crowd its request out: one the page knows as the account, or one carrying a fresh
      // attestation of it from a trusted issuer
      const account = next.guardians.accountId
      if (account !== undefined) {
        const known = next.accounts.get(author) ?? next.joinRequests.get(author)?.accountId
        const t = a.attestation
        const issuer = t === undefined ? undefined : issuerKey(trusting(genesis, next), t.issuerHex)
        const attested = t !== undefined && issuer !== undefined &&
          t.issuedAtMs - genesis.maxAttestationSkewMs <= nowMs && nowMs <= t.expiresAtMs &&
          verifyJoinAttestation(issuer, { logId: genesis.logId, deviceHex: author, accountId: account, issuedAtMs: t.issuedAtMs, expiresAtMs: t.expiresAtMs, groups: t.groups ?? [] }, t.signatureHex)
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
      if (g.accountId !== undefined && next.removedPeople.has(g.accountId)) return reject('AUTHORITY_UNAUTHORIZED', 'this person was removed; a new grant or invitation brings them back')
      const request = next.recoveryRequests.get(a.principalHex)
      if (request === undefined) return reject('AUTHORITY_RECOVERY_REQUEST_UNKNOWN', 'no pending recovery request for this device')
      if (nowMs < request.requestedAtMs + g.delayMs) return reject('AUTHORITY_RECOVERY_DELAY', 'the recovery delay has not passed')
      const shares = recoveryShareCount(g, request)
      if (shares < g.threshold) return reject('AUTHORITY_RECOVERY_BELOW_THRESHOLD', `${shares} of ${g.threshold} guardians answered`)
      const device = deviceSubjectOf(a.principalHex)
      act.enrol(a.principalHex)
      // The recovered device takes the guarded identity: the account's grants through the
      // account, a key-only setter's grants copied to the new key
      if (g.accountId !== undefined && !next.accounts.has(a.principalHex)) act.bind(a.principalHex, g.accountId)
      if (next.settledJoins.has(a.principalHex)) next.settledJoins.set(a.principalHex, true)
      next.returned.set(a.principalHex, { keyringHex: author, ...(signsInAgain(genesis, next) ? {} : { atMs: nowMs }) })
      if (g.principalHex !== undefined) {
        const [from, to] = [act.holderOf(deviceSubjectOf(g.principalHex)), act.holderOf(device)]
        if (from !== to) for (const [set, until] of memberIndex(next).memberOf.get(from) ?? []) {
          const direct = directGrant(set)
          if (direct !== null) act.putGrant(to, direct.role, direct.target, until === NEVER ? undefined : until)
        }
      }
      next.wrapKeys.set(a.principalHex, request.wrapKeyHex)
      next.joinRequests.delete(a.principalHex)
      next.recoveryRequests.delete(a.principalHex)
      break
    }
    case 'remove_person': {
      if (a.accountId !== undefined) {
        const refused = removePerson(act, a.accountId)
        if (refused !== null) return refused
        break
      }
      const [name, seat] = a.seat!, source = next.sources.get(name), theirs = [...next.groupMembers.values()].filter(m => m.seen?.seat === seat && fromOf(m.group)!.source === name).map(m => m.member)
      if (source === undefined || source.out.includes(seat)) return reject('AUTHORITY_MALFORMED', `nobody is in here by seat ${seat} of ${name}`)
      let refused = act.need('admit', PAGE, 'removing a person')
      for (const who of new Set(theirs)) {
        if (refused !== null) return refused
        if (subjectKind(who) === 'account') { refused = removePerson(act, who.slice('acct:'.length)); continue }
        act.removeDevice(principalOfSubject(who))
      }
      if (refused !== null) return refused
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
      const refused = act.need('read', PAGE, 'naming oneself')
      if (refused !== null) return refused
      const key = displayNameKey(author, next.accounts.get(author))
      if (a.displayName === null) next.displayNames.delete(key)
      else next.displayNames.set(key, a.displayName)
      break
    }
    default: return void (a.relation satisfies Exclude<Said['relation'], IdentitySaid>)
  }
  return null
}
