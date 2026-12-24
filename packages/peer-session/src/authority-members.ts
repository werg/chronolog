/**
 * Who is where: the authority's registers looked up by person, group and cohort
 * (docs/AUTHORITY_MODEL.md §5, §2.10). It is made from the registers alone and kept from one fact to the
 * next, so a fact costs what it changes and not what the page has. It also says whom and what a fact changed,
 * which is all that seats and audiences are made anew from.
 */
import { NEVER, accountSubject, directCohort, isOwnCohort, isSomebody, jobCohort, keyringSubject, orgSubject, type Until } from '@chronolog/authority'
import type { AuthorityRegistersRecord, WorksFor } from './datalog-authority.js'
import type { PrincipalId } from '@chronolog/canonical'
import { deviceSubjectOf, principalOfSubject } from './datalog-authority.js'
import { keysChanged, LayeredMap } from './layered-map.js'

/** The registers that say who is where. */
export type MemberRegisters = Pick<AuthorityRegistersRecord, 'devices' | 'accounts' | 'keyringScopes' | 'revoked' | 'grants' | 'groupMembers' |
  'banned' | 'worksFor' | 'joinGroups' | 'roleDefs' | 'domainFinality'>

/** Whom a key works for: a limited key, or a job's. Undefined for everybody else. */
export function workerOf(regs: Pick<MemberRegisters, 'worksFor' | 'accounts'>, key: PrincipalId): WorksFor | undefined {
  const account = regs.accounts.get(key)
  return regs.worksFor.get(account !== undefined ? accountSubject(account) : deviceSubjectOf(key))
}

/** Whether `key` works for the person whose device `by` is. Such a device hands it the keys it may have, with no courier (`recipients` of a key group). */
export function worksForPersonOf(regs: Pick<MemberRegisters, 'worksFor' | 'accounts'>, key: PrincipalId, by: PrincipalId): boolean {
  const person = regs.accounts.get(by)
  return person !== undefined && workerOf(regs, key)?.person === person
}

export interface Members {
  /** The device subjects acting for an account, removed ones too. */
  readonly devices: ReadonlyMap<string, ReadonlyMap<string, true>>
  /** What works for an account: keys and jobs, removed ones too. */
  readonly workers: ReadonlyMap<string, ReadonlyMap<string, true>>
  /** Those kept for a scope. */
  readonly keyrings: ReadonlyMap<string, ReadonlyMap<string, true>>
  /** Members with their ends: of each group, and of each cohort of people's own grants (`isOwnCohort`). */
  readonly members: ReadonlyMap<string, ReadonlyMap<string, number>>
  /** The other way round: which groups and own cohorts somebody, or a set, is in. */
  readonly memberOf: ReadonlyMap<string, readonly Until[]>
  /** `[role, until]` granted to a set of people on a target, by `setTarget`. */
  readonly setGrants: ReadonlyMap<string, readonly Until[]>
  /** Sets that lead somewhere: granted something, or in a group themselves; with the number of these. */
  readonly leading: ReadonlyMap<string, number>
  /** Each end of a grant or membership, with how many have it. */
  readonly ends: ReadonlyMap<number, number>
}

/** What a fact changed. */
export interface MemberChanges {
  /** Accounts, and keys without one: their devices, or what cohorts they are in themselves. */
  readonly people: ReadonlySet<string>
  /** Sets of people that got a grant or a member. */
  readonly named: ReadonlySet<string>
  /** Whether sets were granted something else, or put into others. */
  readonly ways: boolean
}

export const setTarget = (subject: string, target: string): string => `${subject}\u0000${target}`
const NOWHERE: readonly Until[] = []

/** Whom a key acts for: its account's subject, or itself. */
export function personOf(regs: Pick<MemberRegisters, 'accounts'>, device: string): string {
  const account = regs.accounts.get(principalOfSubject(device))
  return account === undefined ? device : `acct:${account}`
}

/** A map of maps, of which a copy is made only for what changes. */
class Nested<V> {
  readonly all: LayeredMap<string, LayeredMap<string, V>>
  readonly #own = new Set<string>()
  constructor(from: ReadonlyMap<string, ReadonlyMap<string, V>>) { this.all = new LayeredMap(from as ReadonlyMap<string, LayeredMap<string, V>>) }

  change(key: string, how: (of: LayeredMap<string, V>) => void): void {
    let of = this.all.get(key)
    if (of === undefined || !this.#own.has(key)) {
      this.#own.add(key)
      this.all.set(key, (of = new LayeredMap(of)))
    }
    how(of)
    if (of.size === 0) { this.all.delete(key); this.#own.delete(key) }
  }
}

const EMPTY: Members = {
  devices: new LayeredMap(), workers: new LayeredMap(), keyrings: new LayeredMap(), members: new LayeredMap(), memberOf: new LayeredMap(), setGrants: new LayeredMap(),
  leading: new LayeredMap(), ends: new LayeredMap(),
}
const NO_REGISTERS: MemberRegisters = {
  devices: new Set(), accounts: new Map(), keyringScopes: new Map(), revoked: new Map(), grants: new Map(), groupMembers: new Map(),
  banned: new Set(), worksFor: new Map(), joinGroups: new Map(), roleDefs: new Map(), domainFinality: new Map(),
}

const count = <K>(of: LayeredMap<K, number>, key: K, by: 1 | -1): void => {
  const n = (of.get(key) ?? 0) + by
  if (n === 0) of.delete(key)
  else of.set(key, n)
}

/** The members after a fact, from those before it and the registers on both sides; from nothing without them. */
export function nextMembers(before: Members = EMPTY, was: MemberRegisters = NO_REGISTERS, now: MemberRegisters): Members & { readonly changes: MemberChanges } {
  const devices = new Nested(before.devices)
  const workers = new Nested(before.workers)
  const keyrings = new Nested(before.keyrings)
  const members = new Nested(before.members)
  const memberOf = new LayeredMap(before.memberOf), setGrants = new LayeredMap(before.setGrants)
  const leading = new LayeredMap(before.leading), ends = new LayeredMap(before.ends)
  const people = new Set<string>(), named = new Set<string>()
  let ways = false

  const leave = (who: string, set: string, until: number): void => {
    members.change(set, m => m.delete(who))
    const rest = (memberOf.get(who) ?? NOWHERE).filter(([s]) => s !== set)
    if (rest.length === 0) memberOf.delete(who)
    else memberOf.set(who, rest)
    if (until !== NEVER) count(ends, until, -1)
    if (isSomebody(who)) people.add(who)
    else { count(leading, who, -1); ways = true }
  }
  const enter = (who: string, set: string, until: number): void => {
    members.change(set, m => m.set(who, until))
    memberOf.set(who, [...(memberOf.get(who) ?? NOWHERE), [set, until]])
    if (until !== NEVER) count(ends, until, 1)
    named.add(set)
    if (isSomebody(who)) people.add(who)
    else { count(leading, who, 1); named.add(who); ways = true }
  }
  const grantSet = (subject: string, role: string, target: string, until: number, by: 1 | -1): void => {
    const key = setTarget(subject, target)
    const rest = (setGrants.get(key) ?? NOWHERE).filter(([r]) => r !== role)
    if (by === 1) setGrants.set(key, [...rest, [role, until]])
    else if (rest.length > 0) setGrants.set(key, rest)
    else setGrants.delete(key)
    if (until !== NEVER) count(ends, until, by)
    count(leading, subject, by)
    if (by === 1) named.add(subject)
    ways = true
  }

  // Keys and whom they act for
  for (const key of new Set([...keysChanged(was.devices, now.devices), ...keysChanged(was.accounts, now.accounts)])) {
    const device = deviceSubjectOf(key)
    const [a, b] = [personOf(was, device), personOf(now, device)]
    if (a === b && was.devices.has(key) === now.devices.has(key)) continue
    if (a !== device) devices.change(a, d => d.delete(device))
    if (b !== device) devices.change(b, d => d.set(device, true))
    people.add(a).add(b).add(device)
  }
  const touch = (hex: string): void => { const device = deviceSubjectOf(hex); people.add(personOf(was, device)).add(personOf(now, device)) }
  for (const hex of keysChanged(was.revoked, now.revoked)) touch(hex)
  for (const who of keysChanged(was.banned, now.banned)) people.add(personOf(was, who)).add(personOf(now, who))
  for (const hex of keysChanged(was.keyringScopes, now.keyringScopes)) {
    const [a, b] = [was.keyringScopes.get(hex), now.keyringScopes.get(hex)]
    if (a === b) continue
    const device = deviceSubjectOf(hex)
    if (a !== undefined) keyrings.change(a, k => k.delete(device))
    if (b !== undefined) { keyrings.change(b, k => k.set(device, true)); named.add(keyringSubject(b)) }
    people.add(device)
  }
  for (const account of keysChanged(was.joinGroups, now.joinGroups)) {
    people.add(`acct:${account}`)
    for (const group of now.joinGroups.get(account) ?? []) named.add(orgSubject(group))
  }

  for (const subject of keysChanged(was.worksFor, now.worksFor)) {
    const [a, b] = [was.worksFor.get(subject), now.worksFor.get(subject)]
    if (a?.person !== undefined) workers.change(accountSubject(a.person), w => w.delete(subject))
    if (b?.person !== undefined) workers.change(accountSubject(b.person), w => w.set(subject, true))
    if (a === undefined && subject.startsWith('acct:')) named.add(jobCohort(subject.slice(5)))
    people.add(subject)
  }

  // Grants and memberships
  for (const key of keysChanged(was.grants, now.grants)) {
    const [a, b] = [was.grants.get(key), now.grants.get(key)]
    if ((a?.untilMs ?? NEVER) === (b?.untilMs ?? NEVER) && (a === undefined) === (b === undefined)) continue
    for (const [g, by] of [[a, -1], [b, 1]] as const) {
      if (g === undefined) continue
      const until = g.untilMs ?? NEVER
      if (!isSomebody(g.subject)) grantSet(g.subject, g.role, g.target, until, by)
      else if (by === 1) enter(g.subject, directCohort(g.role, g.target), until)
      else leave(g.subject, directCohort(g.role, g.target), until)
    }
  }
  for (const key of keysChanged(was.groupMembers, now.groupMembers)) {
    const [a, b] = [was.groupMembers.get(key), now.groupMembers.get(key)]
    if ((a?.untilMs ?? NEVER) === (b?.untilMs ?? NEVER) && (a === undefined) === (b === undefined)) continue
    if (a !== undefined) leave(a.member, a.group, a.untilMs ?? NEVER)
    if (b !== undefined) enter(b.member, b.group, b.untilMs ?? NEVER)
  }

  // What works for somebody may do more or less when they may
  for (const who of [...people]) for (const subject of workers.all.get(who)?.keys() ?? []) people.add(subject)
  return { devices: devices.all, workers: workers.all, keyrings: keyrings.all, members: members.all, memberOf, setGrants, leading, ends, changes: { people, named, ways } }
}

const own = (cohorts: readonly Until[], which: boolean): readonly Until[] => cohorts.filter(([c]) => isOwnCohort(c) === which)
/** What the evaluator asks (`AuthorityFacts`). */
export const memberFacts = (members: Members) => ({
  devicesOf: (account: string): readonly string[] => [...(members.devices.get(`acct:${account}`)?.keys() ?? [])],
  keyringsOf: (scope: string): readonly string[] => [...(members.keyrings.get(scope)?.keys() ?? [])],
  membersOf: (group: string): readonly Until[] => [...(members.members.get(group) ?? [])],
  inDirect: (cohort: string): readonly Until[] => [...(members.members.get(cohort) ?? [])],
  memberOf: (who: string): readonly Until[] => own(members.memberOf.get(who) ?? NOWHERE, false),
  directOf: (who: string): readonly Until[] => own(members.memberOf.get(who) ?? NOWHERE, true),
  grantsOf: (subject: string, target: string): readonly Until[] => members.setGrants.get(setTarget(subject, target)) ?? NOWHERE,
})
