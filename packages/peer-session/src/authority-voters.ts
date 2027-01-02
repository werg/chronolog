/**
 * Who counts where enough of them have to agree (docs/POWERS.md §5, §6), and for whom a key speaks there: read from the registers alone. Whether somebody
 * may do something is another question, which the rights module answers and nobody here asks.
 */
import {
  accountSubject, agreesOf, directCohort, directGrant, isSomebody, keyringSubject, orgSubject, PAGE, sealed, SIGNED_IN, SIGNERS, ANYONE, type Enough, type Place, type RuleRow, type Who,
} from '@chronolog/authority'
import { principalOf, type PrincipalId } from '@chronolog/canonical'
import { ownOf, rulesOnTheWay, targetOf, wayTo } from './authority-acts.js'
import { setTarget, workerOf } from './authority-members.js'
import { actsFor } from './authority-rights.js'
import type { Said } from './authority-relations.js'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import { isAgentAccount, isJoined, keyringKind, memberIndex, withheldFrom, type AuthorityRegisters } from './datalog-authority.js'

const NOTHING: ReadonlySet<string> = new Set()

// Who somebody is

/** Whom this key or account is: a device its account, a keyring the person it is kept for. */
const personBehind = (regs: AuthorityRegisters, subject: string): string => {
  if (!subject.startsWith('pid:')) return subject
  const key = principalOfSubject(subject), account = regs.accounts.get(key) ?? regs.keyringOwners.get(key)?.accountId
  return account === undefined ? subject : accountSubject(account)
}
/** As whom a key acts here, or null: it was not let in, or is out, or its person is. */
export function bodyOf(regs: AuthorityRegisters, key: PrincipalId): string | null {
  if (!isJoined(regs, key) || actsFor(regs, deviceSubjectOf(key)) === null) return null
  return actsFor(regs, personBehind(regs, deviceSubjectOf(key)))
}
/** Whether this works for somebody: a key, a job, or a hosted account. */
const isAgent = (regs: AuthorityRegisters, body: string): boolean => regs.worksFor.has(body) || (body.startsWith('acct:') && isAgentAccount(regs, body.slice(5)))
/** Whom a body answers to: its person if it works for one, else itself. Null: nobody answers for it now. */
function personOfBody(regs: AuthorityRegisters, body: string): string | null {
  if (!isAgent(regs, body)) return body
  const person = regs.worksFor.get(body)?.person
  return person === undefined ? null : actsFor(regs, accountSubject(person))
}

/** All that a rule can mean somebody by: themselves, their own keys, and every set that they are in now. What works for somebody is nobody's crowd: only what names it, or a group it was put into, means it. */
export function namesOf(regs: AuthorityRegisters, body: string, atMs: number): ReadonlySet<string> {
  const { devices, memberOf } = memberIndex(regs), out = new Set([body])
  const scope = body.startsWith('pid:') ? regs.keyringScopes.get(principalOfSubject(body)) : undefined
  for (const device of devices.get(body)?.keys() ?? []) if (bodyOf(regs, principalOfSubject(device)) === body) out.add(device)
  // A keyring that is nobody's is no person
  if (scope !== undefined) out.add(keyringSubject(scope))
  else if (!isAgent(regs, body)) {
    out.add(ANYONE)
    if (body.startsWith('acct:')) {
      out.add(SIGNED_IN)
      for (const group of regs.joinGroups.get(body.slice(5)) ?? []) out.add(orgSubject(group))
    }
  }
  // (a set that is walked grows while it is)
  for (const name of out) for (const [set, until] of memberOf.get(name) ?? []) if (until >= atMs && directGrant(set) === null) out.add(set)
  return out
}

/** At which of these places somebody was given `word`, by any of their names. */
export function givenAt(regs: AuthorityRegisters, names: ReadonlySet<string>, word: string, places: readonly Place[], atMs: number): readonly Place[] {
  const { memberOf, setGrants } = memberIndex(regs), gives = (role: string, until: number): boolean => until >= atMs && regs.roleDefs.get(role)?.caps.includes(word) === true
  const direct = [...names].filter(isSomebody).flatMap(name => (memberOf.get(name) ?? []).flatMap(([set, until]) => { const grant = directGrant(set); return grant === null ? [] : [{ ...grant, until }] }))
  // What everybody signed in has on the page isn't for whom the page names
  const named = direct.some(grant => grant.target === PAGE)
  return places.filter(place => {
    const target = targetOf(place)
    return target !== null && (direct.some(grant => grant.target === target && gives(grant.role, grant.until)) ||
      [...names].some(name => !isSomebody(name) && !(named && name === SIGNED_IN && target === PAGE) && (setGrants.get(setTarget(name, target)) ?? []).some(([role, until]) => gives(role, until))))
  })
}

/** The places where a word has to be given for `has:<word>` in this rule: within what governs itself there, or the governors of `/` would vote in every tenant. */
const within = (regs: AuthorityRegisters, { at }: Pick<RuleRow, 'at'>): readonly Place[] => { const way = wayTo(at); return way.slice(way.indexOf(ownOf(regs, at))) }
/** Whether somebody has the word of `has:<word>` at the place of this rule, all its rules met that no agreement meets. */
function hasWord(regs: AuthorityRegisters, rule: Pick<RuleRow, 'at'>, word: string, names: ReadonlySet<string>, atMs: number): boolean {
  const given = givenAt(regs, names, word, within(regs, rule), atMs)
  if (given.length === 0) return false
  const way = wayTo(rule.at), own = way.indexOf(ownOf(regs, rule.at)), governs = givenAt(regs, names, 'govern', way, atMs).map(place => way.indexOf(place))
  const asked = rulesOnTheWay(regs, rule.at).filter(r => r.to === undefined && (r.may.includes(word) || r.may.includes('*')) && (sealed(r) || way.indexOf(r.at) >= own))
  return given.some(place => asked.every(r => r.ways.some(w => (w === 'here' ? way.indexOf(place) >= way.indexOf(r.at) : w === 'above' ? governs.some(g => g < way.indexOf(r.at)) : typeof w === 'object'))))
}

/** Whether one of `of` means this body in this rule now. `without`: words that the key that speaks doesn't have yet. */
export function means(regs: AuthorityRegisters, rule: Pick<RuleRow, 'at'>, of: readonly Who[], body: string, atMs: number, without: ReadonlySet<string> = NOTHING): boolean {
  const names = namesOf(regs, body, atMs)
  return of.some(who => {
    if (who === SIGNERS) return Object.keys(regs.signers.devices).some(id => names.has(`pid:${id}`))
    if (!who.startsWith('has:')) return names.has(who) || (who.startsWith('pid:') && bodyOf(regs, principalOfSubject(who)) === body)
    const word = who.slice(4)
    return !without.has(word) && !isAgent(regs, body) && hasWord(regs, rule, word, names, atMs)
  })
}

// Who may vote

/** Who could be meant by `of`, and maybe others: only these are looked at one by one. */
function candidates(regs: AuthorityRegisters, rule: Pick<RuleRow, 'at'>, of: readonly Who[]): ReadonlySet<string> {
  const { members, keyrings, setGrants } = memberIndex(regs), out = new Set<string>(), seen = new Set<string>()
  const walk = (who: string): void => {
    if (seen.has(who)) return
    seen.add(who)
    if (isSomebody(who)) out.add(personBehind(regs, who))
    else if (who === SIGNERS) for (const id of Object.keys(regs.signers.devices)) walk(`pid:${id}`)
    else if (who.startsWith('has:')) {
      const word = who.slice(4), targets = new Set(within(regs, rule).flatMap(place => targetOf(place) ?? [])), roles = new Set([...regs.roleDefs].filter(([, { caps }]) => caps.includes(word)).map(([role]) => role))
      for (const role of roles) for (const target of targets) for (const one of members.get(directCohort(role, target))?.keys() ?? []) walk(one)
      for (const [key, given] of setGrants) {
        const [subject, target] = key.split('\u0000') as [string, string]
        if (targets.has(target) && given.some(([role]) => roles.has(role))) walk(subject)
      }
    }
    else if (who.startsWith('keyring:')) for (const one of keyrings.get(who.slice('keyring:'.length))?.keys() ?? []) walk(one)
    else if (who === ANYONE || who === SIGNED_IN || who.startsWith('org:')) for (const key of regs.devices) out.add(personBehind(regs, deviceSubjectOf(key)))
    else for (const one of members.get(who)?.keys() ?? []) walk(one)
  }
  of.forEach(walk)
  return out
}
/** Whether somebody was let in, or a rule names them: they count also while they have no device here, so nobody gains by taking away the only one. */
const isKnown = (regs: AuthorityRegisters, body: string, of: readonly Who[]): boolean =>
  actsFor(regs, body) !== null && (of.includes(body) || (body.startsWith('pid:') ? isJoined(regs, principalOfSubject(body)) : memberIndex(regs).devices.has(body)))

/** Who counts as the author of something: who wrote it, whom they work for, and all that works for that person. */
export function authorsOwn(regs: AuthorityRegisters, by: PrincipalId): ReadonlySet<string> {
  const author = personBehind(regs, deviceSubjectOf(by)), person = personOfBody(regs, author) ?? author
  return new Set([author, person, ...memberIndex(regs).workers.get(person)?.keys() ?? []])
}
/** Everybody who counts by this `agree` of a rule now, each once: people, and agents that it names or counts by the head. `by` is who proposes it. */
export function votersOf(regs: AuthorityRegisters, rule: Pick<RuleRow, 'at'>, enough: Enough, atMs: number, by?: PrincipalId): readonly string[] {
  const { of } = enough, { workers } = memberIndex(regs), out = new Set([...candidates(regs, rule, of)].filter(body => isKnown(regs, body, of) && means(regs, rule, of, body, atMs)))
  if (enough.each === 'agent') for (const person of [...out]) for (const agent of workers.get(person)?.keys() ?? []) if (isKnown(regs, agent, of)) out.add(agent)
  if (enough.notAuthor === true && by !== undefined) for (const own of authorsOwn(regs, by)) out.delete(own)
  return [...out].sort()
}

// For whom a key speaks

/** What kind of key it is, as `Enough.keys` has them. */
function kindOfKey(regs: AuthorityRegisters, key: PrincipalId): 'code' | 'device' | 'passkey' {
  const proof = regs.signers.proofs[key]
  if (proof !== undefined) return proof
  return !regs.keyringScopes.has(key) ? 'device' : keyringKind(regs, key) === 'approval' ? 'passkey' : 'code'
}
/** Whether all that is asked is to let in a device that signed in as `person`, with no more than it asked for: what somebody comes back with when no device of theirs is left. */
function letsBack(regs: AuthorityRegisters, person: string, [a, ...more]: readonly Said[]): boolean {
  if (a?.relation !== 'approve_join' || more.length > 0) return false
  const request = regs.joinRequests.get(a.principalHex)
  return request?.accountId !== undefined && accountSubject(request.accountId) === person && (a.role === undefined || a.role === (request.role ?? regs.defaultRole))
}
/** Whether this asks no more than that one who has a word does it: no vote, no time, no kind of key. */
export const isUse = ({ of, need, keys, acts, together, from, notAuthor, voteMs, waitMs, votes }: Enough): boolean => need === 1 && of.every(who => who.startsWith('has:')) &&
  [keys, acts, together, from, notAuthor, voteMs, waitMs, votes].every(more => more === undefined)
/** Whether whoever does it with this key has met the rule by using the word it has, which a keyring does as a device does. Never with a secret that the host has. */
export function metByUse(regs: AuthorityRegisters, rule: RuleRow, key: PrincipalId, atMs: number): boolean {
  const body = bodyOf(regs, key)
  if (body === null || (regs.keyringScopes.has(key) && regs.keyringOwners.get(key)?.hostHeld !== false)) return false
  const without = withheldFrom(regs, deviceSubjectOf(key)) ?? NOTHING
  return agreesOf(rule).some(enough => isUse(enough) && means(regs, rule, enough.of, body, atMs, without))
}
/** Whether an agent was lent its person's voice: it was given `govern` at or above the place, or every word that the rule holds back. */
function speaksForPerson(regs: AuthorityRegisters, { at, may }: Pick<RuleRow, 'at' | 'may'>, agent: string, atMs: number): boolean {
  const names = namesOf(regs, agent, atMs), way = wayTo(at), lent = (word: string): boolean => givenAt(regs, names, word, way, atMs).length > 0
  return lent('govern') || may.every(lent)
}
/**
 * For whom a key speaks by this `agree`: itself or its person, if they count by it now. Null: for nobody. A sign-in service is believed whose a key is, also for somebody
 * whom the rule names; `has:<word>` means no key that lacks that word until somebody confirms it.
 */
export function speaksFor(regs: AuthorityRegisters, rule: Pick<RuleRow, 'at' | 'may'>, enough: Enough, key: PrincipalId, asked: readonly Said[], atMs: number): string | null {
  const body = bodyOf(regs, key), kind = kindOfKey(regs, key)
  if (body === null || (enough.keys !== undefined && !enough.keys.includes(kind))) return null
  // A key that a rule names itself, or as a signer, is that key: no other key of its person stands in for it
  const own = deviceSubjectOf(key), signs = enough.of.includes(SIGNERS) && Object.keys(regs.signers.devices).some(id => principalOf(id) === key)
  const of = [...enough.of.filter(who => who !== SIGNERS && (!who.startsWith('pid:') || who === own)), ...(signs ? [own] : [])]
  // A keyring of a person is for coming back. A passkey votes too, and a recovery code where the rule asks for one; never with a secret that the host has, which could speak with it
  if (regs.keyringScopes.has(key) && body.startsWith('acct:') && !letsBack(regs, body, asked) &&
    (regs.keyringOwners.get(key)?.hostHeld !== false || (kind === 'code' && enough.keys === undefined && !of.includes(own)))) return null
  const without = withheldFrom(regs, deviceSubjectOf(key)) ?? NOTHING
  if (means(regs, rule, of, body, atMs, without)) return body
  const person = workerOf(regs, key) === undefined ? null : personOfBody(regs, body)
  if (person === null || !means(regs, rule, of, person, atMs, without)) return null
  return enough.each === 'agent' ? body : speaksForPerson(regs, rule, body, atMs) ? person : null
}
