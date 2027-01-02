/**
 * Who is where: the authority's registers looked up by person and group
 * (docs/AUTHORITY_MODEL.md §5, §2.10). It is made from the registers alone and kept from one fact to the
 * next, so a fact costs what it changes and not what the page has. It also says whom and what a fact changed,
 * which is all that seats and audiences are made anew from.
 */
import { NEVER, accountSubject, isSomebody, setOf, type Until } from '@chronolog/authority'
import { admissionOf, type AgentRegister, type AuthorityRegistersRecord } from './authority-registers.js'
import type { PrincipalId } from '@chronolog/canonical'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import { keysChanged, LayeredMap } from './layered-map.js'

/** The registers that say who is where. */
export type MemberRegisters = Pick<AuthorityRegistersRecord, 'devices' | 'accounts' | 'deputies' | 'keyringScopes' | 'revoked' | 'powers' | 'words' | 'groupMembers' | 'fills' | 'admissions' | 'agents' |
  'banned' | 'removedPeople' | 'joinGroups' | 'domainFinality'>

/** For whom a key works: an agent's for whoever answers for that (null while nobody does), and one that a loan made for the person who lent. Undefined for everybody else. */
export function workerOf(regs: Pick<MemberRegisters, 'accounts' | 'agents' | 'deputies'>, key: PrincipalId): Pick<AgentRegister, 'person' | 'page'> | undefined {
  const deputy = regs.deputies.get(key), account = regs.accounts.get(key)
  return deputy !== undefined ? { person: deputy.account } : account === undefined ? undefined : regs.agents.get(account)
}

/** Whether `key` works for the person whose device `by` is. Such a device hands it the keys it may have, with no courier (`recipients` of a key group). */
export function worksForPersonOf(regs: Pick<MemberRegisters, 'accounts' | 'agents' | 'deputies'>, key: PrincipalId, by: PrincipalId): boolean {
  const person = regs.accounts.get(by)
  return person !== undefined && workerOf(regs, key)?.person === person
}

export interface Members {
  /** The device subjects acting for an account, removed ones too. */
  readonly devices: ReadonlyMap<string, ReadonlyMap<string, true>>
  /** What works for an account (`workerOf`), removed ones too: agents by their accounts, and keys that a loan made. */
  readonly workers: ReadonlyMap<string, ReadonlyMap<string, true>>
  /** The members of each group, with their ends. Among them the set that fills it (`setOf`), if one does. */
  readonly members: ReadonlyMap<string, ReadonlyMap<string, number>>
  /** The other way round: which groups somebody, or a set, was put into. */
  readonly memberOf: ReadonlyMap<string, readonly Until[]>
  /** Sets that lead somewhere: given something, or in a group themselves; with the number of these. What is lent to a set doesn't count, nor does it for cohorts. */
  readonly leading: ReadonlyMap<string, number>
  /** Each end of a power or membership, with how many have it. */
  readonly ends: ReadonlyMap<number, number>
}

/** What a fact changed. */
export interface MemberChanges {
  /** Accounts, and keys without one: their devices, where they are in, and what they have themselves. An agent is one of them where that is so of its person. */
  readonly people: ReadonlySet<string>
  /** Whether sets were given something else, or put into others. */
  readonly ways: boolean
}

const NOWHERE: readonly Until[] = []

/** Whom a key acts for: its account's subject, or itself. */
export function personOf(regs: Pick<MemberRegisters, 'accounts'>, device: string): string {
  const account = regs.accounts.get(principalOfSubject(device))
  return account === undefined ? device : accountSubject(account)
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

const EMPTY: Members = { devices: new LayeredMap(), workers: new LayeredMap(), members: new LayeredMap(), memberOf: new LayeredMap(), leading: new LayeredMap(), ends: new LayeredMap() }
const NO_REGISTERS: MemberRegisters = {
  devices: new Map(), accounts: new Map(), deputies: new Map(), keyringScopes: new Map(), revoked: new Map(), powers: new Map(), words: new Map(), groupMembers: new Map(), fills: new Map(), admissions: new Map(),
  agents: new Map(), banned: new Set(), removedPeople: new Map(), joinGroups: new Map(), domainFinality: new Map(),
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
  const members = new Nested(before.members)
  const memberOf = new LayeredMap(before.memberOf)
  const leading = new LayeredMap(before.leading), ends = new LayeredMap(before.ends)
  const people = new Set<string>()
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
    if (isSomebody(who)) people.add(who)
    else { count(leading, who, 1); ways = true }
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
  for (const account of keysChanged(was.removedPeople, now.removedPeople)) people.add(accountSubject(account))
  for (const who of keysChanged(was.banned, now.banned)) people.add(personOf(was, who)).add(personOf(now, who))
  for (const hex of keysChanged(was.keyringScopes, now.keyringScopes)) if (was.keyringScopes.get(hex) !== now.keyringScopes.get(hex)) people.add(deviceSubjectOf(hex))
  for (const account of keysChanged(was.joinGroups, now.joinGroups)) people.add(accountSubject(account))
  for (const key of keysChanged(was.admissions, now.admissions)) if (was.admissions.get(key) !== now.admissions.get(key)) people.add(admissionOf(key).who)

  const works = (who: string, a: string | null | undefined, b: string | null | undefined): void => {
    if (a != null) workers.change(accountSubject(a), w => w.delete(who))
    if (b != null) workers.change(accountSubject(b), w => w.set(who, true))
    people.add(who)
  }
  for (const account of keysChanged(was.agents, now.agents)) works(accountSubject(account), was.agents.get(account)?.person, now.agents.get(account)?.person)
  for (const key of keysChanged(was.deputies, now.deputies)) works(deviceSubjectOf(key), was.deputies.get(key)?.account, now.deputies.get(key)?.account)

  // Powers and memberships
  for (const id of keysChanged(was.powers, now.powers)) {
    const [a, b] = [was.powers.get(id), now.powers.get(id)]
    if (a === b) continue
    for (const [p, by] of [[a, -1], [b, 1]] as const) {
      if (p === undefined) continue
      if (p.until !== undefined) count(ends, p.until, by)
      if (isSomebody(p.who)) people.add(p.who)
      else if (p.from === undefined) { count(leading, p.who, by); ways = true }
    }
  }
  for (const key of keysChanged(was.groupMembers, now.groupMembers)) {
    const [a, b] = [was.groupMembers.get(key), now.groupMembers.get(key)]
    if ((a?.until ?? NEVER) === (b?.until ?? NEVER) && (a === undefined) === (b === undefined)) continue
    if (a !== undefined) leave(a.member, a.group, a.until ?? NEVER)
    if (b !== undefined) enter(b.member, b.group, b.until ?? NEVER)
  }
  for (const group of keysChanged(was.fills, now.fills)) {
    const [a, b] = [was.fills.get(group), now.fills.get(group)].map(row => (row === undefined ? null : setOf(row.filled))) as [string | null, string | null]
    if (a === b) continue
    if (a !== null) leave(a, group, NEVER)
    if (b !== null) enter(b, group, NEVER)
  }

  // What works for somebody may do more or less when they may, and so what works for that (which is gone through here too, as it comes in)
  for (const who of people) for (const subject of workers.all.get(who)?.keys() ?? []) people.add(subject)
  return { devices: devices.all, workers: workers.all, members: members.all, memberOf, leading, ends, changes: { people, ways } }
}
