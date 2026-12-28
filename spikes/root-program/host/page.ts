/**
 * One description of who may do what, and both of its forms: the registers that today's authority code reads, and the rows of the root's state.
 */
import {
  ANYONE, NEVER, PAGE, SIGNED_IN, STANDARD_ROLES, directCohort, isSomebody, type RoleDefinition, RUNTIME_CAPABILITIES,
} from '@chronolog/authority'
import { blake3Sync, hexToBytes, utf8 } from '@chronolog/canonical'
import { AuthorityRegisters, LogAuthorityView, createLog, createLogIdentity, LogService, type DomainLogGenesis } from '@chronolog/peer-session'
import { authorityGenesisOf } from '../../../packages/peer-session/src/log-session-genesis.ts'
import { mapOf, record, type Nodes, type Row } from './tree.ts'

export interface Key { readonly id: string; readonly account?: string; readonly state?: 'revoked' | 'banned' }
export interface Page {
  readonly keys: readonly Key[]
  /** Accounts that were removed or banned. */
  readonly gone?: Readonly<Record<string, 'removed' | 'banned'>>
  readonly grants: readonly (readonly [subject: string, role: string, target: string, until?: number])[]
  readonly members: readonly (readonly [group: string, member: string, until?: number])[]
  readonly cuts: readonly string[]
  readonly roles?: readonly RoleDefinition[]
}

let genesisOnce: Promise<DomainLogGenesis> | undefined
export const CREATOR = createLogIdentity()
const genesis = (): Promise<DomainLogGenesis> => (genesisOnce ??= createLog(new LogService({ identity: createLogIdentity() }), { creator: CREATOR, creatorAccountId: 'owner' }))
export const CREATOR_KEY: Key = { id: CREATOR.id, account: 'owner' }
const OWNER_GRANT = ['acct:owner', 'owner', PAGE] as const

/** Today's view of this page: what the fold asks at every write. */
export async function today(page: Page): Promise<LogAuthorityView> {
  const g = await genesis(), regs = AuthorityRegisters.initial(authorityGenesisOf(g)), grantKey = (...a: string[]): string => a.join('\0')
  regs.grants.clear()
  for (const { id, account, state } of page.keys) {
    regs.devices.add(id as never)
    if (account !== undefined) regs.accounts.set(id as never, account)
    if (state === 'revoked') regs.revoked.set(id as never, 1 as never)
    if (state === 'banned') regs.banned.add(`pid:${id}`)
  }
  for (const [account, how] of Object.entries(page.gone ?? {})) if (how === 'removed') regs.removedPeople.set(account, 1 as never); else regs.banned.add(`acct:${account}`)
  for (const r of page.roles ?? []) regs.roleDefs.set(r.name, r)
  for (const [subject, role, target, untilMs] of [OWNER_GRANT, ...page.grants]) {
    regs.grants.set(grantKey(subject, role, target), { subject, role, target, ...(untilMs === undefined ? {} : { untilMs }) } as never)
    // The rules see somebody's own grants by the cohorts of the page, which a real change numbers (`settleRights`)
    const cohort = directCohort(role, target)
    if (isSomebody(subject) && !regs.cohorts.has(cohort)) regs.cohorts.set(cohort, { number: 1000 + regs.cohorts.size } as never)
  }
  for (const [group, member, untilMs] of page.members) regs.groupMembers.set(grantKey(group, member), { group, member, ...(untilMs === undefined ? {} : { untilMs }) } as never)
  for (const cut of page.cuts) regs.cuts.add(cut)
  const view = new LogAuthorityView(g)
  view.installBase({ throughMs: 0, entryCount: 1, registers: regs })
  return view
}

export const WHO = 1, CONDITION = 2, TOPIC = 3
const ANY = 1, SIGNED = 2, VISITORS = 3, SEATS = 7
const GONE = 1, BANNED = 2, ACCOUNT = 4
export class Out {
  #b: number[] = []
  u8(n: number): this { this.#b.push(n & 255); return this }
  u16(n: number): this { return this.u8(n).u8(n >> 8) }
  u32(n: number): this { return this.u16(n).u16(n >>> 16) }
  u64(n: bigint | number): this { const b = BigInt.asUintN(64, BigInt(n)); return this.u32(Number(b & 0xffff_ffffn)).u32(Number(b >> 32n)) }
  put(b: Uint8Array): this { for (const x of b) this.#b.push(x); return this }
  name(b: Uint8Array): this { return this.u8(b.length).put(b) }
  done(): Uint8Array { return Uint8Array.from(this.#b) }
}
const digestOf = (subject: string): Uint8Array => blake3Sync(utf8(subject))
const place = (target: string): string => (target === PAGE ? '/' : target.slice('topic:'.length))

/** Numbers of words: the eleven, then those of apps. */
export const words = new Map<string, number>(RUNTIME_CAPABILITIES.map((c, i) => [c, i]))
export const word = (cap: string): number => { let n = words.get(cap); if (n === undefined) words.set(cap, n = words.size); if (n > 63) throw new Error('too many words for the spike'); return n }
const mask = (caps: readonly string[]): bigint => caps.reduce((m, c) => m | 1n << BigInt(word(c)), 0n)

interface Own { flags: number; person?: Uint8Array; in: [set: number, until: number][]; may: [words: bigint, until: number, place: string][] }

/**
 * The rows of the root's state for this page. What somebody is given themselves is a row of their own, so that it can be told from what a group gives
 * them: that decides who is a visitor. `anyRow` is the other reading of "whoever no row names": a row anywhere ends it, not only one on the page.
 */
export function rowsOf(page: Page, anyRow = false): Row[] {
  const roles = new Map([...STANDARD_ROLES, ...page.roles ?? []].map(r => [r.name, r.caps])), capsOf = (role: string): readonly string[] => roles.get(role) ?? []
  const grants = [OWNER_GRANT, ...page.grants].map(([s, r, t, u]) => [s, r, t, u ?? NEVER] as const)
  const sets = new Map<string, number>([[ANYONE, ANY], [SIGNED_IN, SIGNED], ['@visitors', VISITORS]]), own = new Map<string, Own>()
  const setOf = (name: string): number => { let n = sets.get(name); if (n === undefined) sets.set(name, n = sets.size + 13); return n }
  const row = (who: string): Own => { let o = own.get(who); if (o === undefined) own.set(who, o = { flags: 0, in: [], may: [] }); return o }
  const setRow = (name: string): Own => { setOf(name); return row(name) }
  // Keys and people. A key without an account is a person of its own
  const accountOf = new Map(page.keys.map(k => [k.id, k.account])), person = (subject: string): string | null => {
    if (!subject.startsWith('pid:')) return subject
    return accountOf.get(subject.slice(4)) === undefined ? subject : null // today what is given to a key that has an account counts for nobody
  }
  const keyRow = (id: string, account: string | undefined, flags = 0): void => {
    const who = account === undefined ? `pid:${id}` : `acct:${account}`
    own.set(`key ${id}`, { flags, person: digestOf(who), in: [], may: [] })
    row(who).flags |= account === undefined ? 0 : ACCOUNT
  }
  for (const k of page.keys) keyRow(k.id, k.account, k.state === 'revoked' ? GONE : k.state === 'banned' ? BANNED : 0)
  for (const s of [...grants.map(g => g[0]), ...page.members.map(m => m[1])]) if (s.startsWith('pid:') && !accountOf.has(s.slice(4))) { keyRow(s.slice(4), undefined); accountOf.set(s.slice(4), undefined) }
  for (const [account, how] of Object.entries(page.gone ?? {})) row(`acct:${account}`).flags |= how === 'removed' ? GONE : BANNED
  for (const s of grants.map(g => g[0])) if (s.startsWith('acct:')) row(s).flags |= ACCOUNT
  // Members
  for (const [group, member, until = NEVER] of page.members) {
    const who = person(member)
    if (who !== null) (isSomebody(who) ? row(who) : setRow(who)).in.push([setOf(group), until])
  }
  // Powers
  for (const [subject, role, target, until] of grants) {
    const caps = mask(capsOf(role)), at = place(target), who = person(subject)
    if (who === null) continue
    if (isSomebody(who)) {
      row(who).may.push([caps, until, at])
      if (anyRow) row(who).may.push([0n, NEVER, '/'])
    } else {
      const set = subject === SIGNED_IN && target === PAGE ? '@visitors' : subject
      setRow(set).may.push([caps, until, at])
    }
  }
  // A cut: for everything but `read` the power has to be given here or below, or its holder governs the page
  const rows = page.cuts.map((cut): Row => conditionRow(place(cut), [...words.keys()].filter(w => w !== 'read'), [[0, 0], [1, 0]]))
  for (const [who, o] of own) {
    const out = new Out().u8(o.flags)
    if (o.person !== undefined) out.put(o.person)
    out.u8(o.in.length)
    for (const [set, until] of o.in) out.u32(set).u64(until)
    out.u8(o.may.length)
    for (const [w, until, at] of o.may) out.u64(w).u64(until).name(utf8(at))
    const key = who.startsWith('key ') ? new Out().u8(3).put(hexToBytes(who.slice(4))) : isSomebody(who) ? new Out().u8(2).put(digestOf(who)) : new Out().u8(1).u32(setOf(who))
    rows.push({ table: WHO, key: key.done(), value: out.done() })
  }
  return rows
}
export const conditionRow = (at: string, caps: readonly string[], ways: readonly (readonly [need: number, set: number])[]): Row => {
  const out = new Out().u8(1).u64(mask(caps)).u8(ways.length)
  for (const [need, set] of ways) out.u8(need).u32(set)
  return { table: CONDITION, key: utf8(at), value: out.done() }
}

const PROGRAM = new Uint8Array(32).fill(0xab)
export const topicValue = (root: Uint8Array): Uint8Array => { const v = new Uint8Array(64); v.set(PROGRAM); v.set(root, 32); return v }
export const topicRow = (name: string, root: Uint8Array): Row => ({ table: TOPIC, key: utf8(name), value: topicValue(root) })
export const accountKey = (n: number): Uint8Array => new Out().u32(n).done()
/** The state of a topic with so many accounts. */
export const workState = (nodes: Nodes, accounts: number): Uint8Array =>
  mapOf(nodes, Array.from({ length: accounts }, (_, i): Row => ({ table: 1, key: accountKey(i), value: new Out().u64(0).done() })))
/** The state of the kernel in between: who has a seat, and the topics below it. */
export const doorState = (nodes: Nodes, page: Page, topics: readonly Row[]): Uint8Array => {
  const people = new Set(page.keys.map(k => (k.account === undefined ? `pid:${k.id}` : `acct:${k.account}`)))
  const rights = [...people].map((who): Row => ({ table: WHO, key: new Out().u8(2).put(digestOf(who)).done(), value: new Out().u8(ACCOUNT).u8(1).u32(SEATS).u64(NEVER).u8(0).done() }))
  return record(nodes, mapOf(nodes, rights), mapOf(nodes, topics))
}
export const rootState = (nodes: Nodes, rights: readonly Row[], topics: readonly Row[]): Uint8Array => record(nodes, mapOf(nodes, rights), mapOf(nodes, topics))

export interface Write { readonly by: string; readonly at: number; readonly cap: string; readonly topic: string; readonly account?: number; readonly n?: number; readonly along?: readonly string[]; readonly fuel?: number; readonly unsigned?: boolean; readonly extra?: number }
const LOG = new Uint8Array(32).fill(0xdd)
/** A step's input for the root: the state, the entry, and who signed it. */
export function inputOf(root: Uint8Array, w: Write): Uint8Array {
  const along = (w.along ?? []).map(hexToBytes), extra = w.extra ?? 88
  const entry = new Out().u8(1).put(LOG).put(hexToBytes(w.by)).u64(w.at).u64(w.fuel ?? 1_000_000).u8(word(w.cap)).name(utf8(w.topic)).u8(along.length)
  for (const key of along) entry.put(key)
  entry.u16(12 + extra).u32(w.account ?? 0).u64(w.n ?? 1).put(new Uint8Array(extra).fill(0x61))
  const bytes = entry.done(), hash = blake3Sync(bytes), signers = w.unsigned === true ? [] : [hexToBytes(w.by), ...along]
  const out = new Out().put(root).u8(0).put(new Uint8Array(32)).u64(w.fuel ?? 1_000_000).u16(bytes.length).put(bytes).u8(signers.length)
  for (const key of signers) out.put(key).put(hash)
  return out.done()
}
export interface Said { readonly yes: boolean; readonly why: number; readonly facts: number; readonly fuel: number; readonly root: Uint8Array; readonly result: bigint }
export function said(answer: Uint8Array): Said {
  const v = new DataView(answer.buffer, answer.byteOffset, answer.length), yes = answer[0] === 1
  return { yes, why: answer[1]!, facts: v.getUint32(2, true), fuel: Number(v.getBigUint64(6, true)), root: answer.slice(14, 46), result: yes ? v.getBigInt64(answer.length - 8, true) : 0n }
}
export const idOf = (n: number): string => Buffer.from(blake3Sync(utf8(`key ${n}`))).toString('hex')

/** A page with so many people as they are in use: a team that all are in, ten groups each with a part of the rooms, some with rights of their own. */
export function pageOf(people: number): Page {
  const keys = [CREATOR_KEY, ...Array.from({ length: people - 1 }, (_, i): Key => ({ id: idOf(i), account: `a${i}` }))]
  if (people === 1) return { keys, grants: [], members: [], cuts: [] }
  const others = keys.slice(1)
  return {
    keys, cuts: ['topic:vault'],
    grants: [
      ['grp:team', 'writer', PAGE], [SIGNED_IN, 'reader', PAGE], ['grp:all', 'reader', 'topic:rooms'],
      ...Array.from({ length: 10 }, (_, i) => [`grp:g${i}`, 'admin', `topic:rooms/${i}`] as const),
      ...others.filter((_, i) => i % 10 === 0).map((k, i) => [`acct:${k.account!}`, 'writer', `topic:rooms/${i % 1000}`] as const),
      ...others.slice(0, 3).map(k => [`acct:${k.account!}`, 'admin', PAGE] as const),
    ],
    members: [['grp:all', 'grp:team'], ...others.map(k => ['grp:team', `acct:${k.account!}`] as const), ...others.map((k, i) => [`grp:g${i % 10}`, `acct:${k.account!}`] as const)],
  }
}
