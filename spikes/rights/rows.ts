/** Today's registers as the rows of `rust/core/rights`. */
import { accountSubject, ANYONE, isRuntimeCapability, isSomebody, NEVER, PAGE, RUNTIME_CAPABILITIES, SIGNED_IN, topicTarget } from '@chronolog/authority'
import { blake3Sync, hexToBytes, utf8 } from '@chronolog/canonical'
import type { AuthorityRegisters } from '../../packages/peer-session/src/datalog-authority.ts'
import { decidedCaps, isGatedSubject } from '../../packages/peer-session/src/authority-values.ts'
import { withheldFrom, type AuthorityGenesis } from '../../packages/peer-session/src/datalog-authority.ts'

export const GONE = 1, BANNED = 2, ACTS = 8, LENT = 16, UNCONFIRMED = 32, KEPT = 64, KEYRING = 128, FOUNDER = 256, JOINED = 512, INVITATION = 1024, ORG = 2048, ELSEWHERE = 4096
const VISITORS = '@visitors', EVERY_ORG = 'org:*', INVITED = '@invite'
/** Numbers of sets and of words: the same before and after, for all that this process looks at. */
const sets = new Map<string, number>([[ANYONE, 1], [SIGNED_IN, 2], [VISITORS, 3], [EVERY_ORG, 4], [INVITED, 5]])
export const setOf = (name: string): number => { let n = sets.get(name); if (n === undefined) sets.set(name, n = sets.size + 12); return n }
export const setName = (n: number): string => [...sets].find(([, m]) => m === n)?.[0] ?? `set ${n}`
const apps = new Map<string, number>()
export const word = (cap: string): number => {
  if (isRuntimeCapability(cap)) return RUNTIME_CAPABILITIES.indexOf(cap)
  let n = apps.get(cap)
  if (n === undefined) apps.set(cap, n = apps.size + 32)
  return n
}
export const wordName = (n: number): string => (n < 11 ? RUNTIME_CAPABILITIES[n]! : n === 11 ? 'vouch' : n === 12 ? 'enter' : [...apps].find(([, m]) => m === n)?.[0] ?? `word ${n}`)
const maskOf = (caps: readonly string[]): number => caps.filter(isRuntimeCapability).reduce((m, c) => m | 1 << word(c), 0) >>> 0
const ALL_WORDS = maskOf(RUNTIME_CAPABILITIES), ENTER = 1 << 12

const digests = new Map<string, string>()
const latin = (b: Uint8Array): string => Buffer.from(b).toString('latin1')
/** A person's id: an account's, by its name. */
export const personId = (account: string): string => { let d = digests.get(account); if (d === undefined) digests.set(account, d = latin(blake3Sync(utf8(accountSubject(account))))); return d }
export const keyId = (id: string): string => latin(hexToBytes(id))
export const placeOf = (target: string): string => {
  if (target === PAGE) return '/'
  const at = target.indexOf(':'), kind = target.slice(0, at), name = Buffer.from(target.slice(at + 1)).toString('latin1')
  return kind !== 'topic' ? `${kind} ${name}` : name === '/' || name === '/*' ? '*' : name
}
export const setPlace = (n: number): string => `set ${n.toString(16).padStart(8, '0')}`

export class Out {
  readonly #b: number[] = []
  u8(n: number): this { this.#b.push(n & 255); return this }
  u16(n: number): this { return this.u8(n).u8(n >> 8) }
  u32(n: number): this { return this.u16(n).u16(n >>> 16) }
  u64(n: number): this { return this.u32(n % 2 ** 32).u32(Math.floor(n / 2 ** 32)) }
  raw(s: string): this { for (let i = 0; i < s.length; i++) this.#b.push(s.charCodeAt(i)); return this }
  name(s: string): this { return this.u16(s.length).raw(s) }
  done(): string { return String.fromCharCode(...this.#b.slice(0, 60_000)) + (this.#b.length > 60_000 ? latin(Uint8Array.from(this.#b.slice(60_000))) : '') }
}

export type Rows = Map<string, string>
interface Own { flags: number; whose?: string; came?: readonly [string, number]; sets: [number, number][]; may: [words: number, app: number, until: number, place: string][] }
export type WayRow = readonly [kind: 0 | 1 | 2 | 3 | 6] | readonly [kind: 4 | 5, of: number, need: number, parts: number, wait: number]
export interface RuleRow { readonly kind: number; readonly words: number; readonly apps: boolean; readonly ways: readonly WayRow[] }
export const ruleRow = (rules: readonly RuleRow[]): string => {
  const o = new Out().u8(rules.length)
  for (const r of rules) {
    o.u8(r.kind).u32(r.words).u8(r.apps ? 1 : 0).u8(r.ways.length)
    for (const w of r.ways) { o.u8(w[0]); if (w.length > 1) o.u32(w[1]!).u16(w[2]!).u16(w[3]!).u64(w[4]!) }
  }
  return o.done()
}

/** The topics where a history of its own begins, of those that `targets` name or that stand above them. */
export const beginnings = (regs: AuthorityRegisters, targets: Iterable<string>): Set<string> => {
  const out = new Set<string>()
  for (const t of targets) {
    if (!t.startsWith('topic:')) continue
    const parts = t.slice(6).split('/')
    for (let i = 1; i <= parts.length; i++) {
      const name = parts.slice(0, i).join('/')
      if (name !== '' && !name.endsWith('*') && regs.domainOf(name) === name) out.add(name)
    }
  }
  return out
}
export const targetsOf = (regs: AuthorityRegisters): string[] => [...new Set([...[...regs.grants.values()].map(g => g.target), ...regs.cuts, ...[...regs.settings.keys()].map(topicTarget)])]

export function rowsOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, alsoTargets: Iterable<string> = [], nowMs: number = regs.timeMs): Rows {
  const own = new Map<string, Own>()
  const row = (key: string): Own => { let o = own.get(key); if (o === undefined) own.set(key, o = { flags: 0, sets: [], may: [] }); return o }
  const setKey = (n: number): string => `\x01\x01${new Out().u32(n).done()}`
  const personKey = (account: string): string => `\x01\x02${personId(account)}`, keyKey = (id: string): string => `\x01\x03${keyId(id)}`
  const rowOf = (subject: string): Own => {
    if (subject.startsWith('acct:')) return row(personKey(subject.slice(5)))
    if (subject.startsWith('pid:')) return row(keyKey(subject.slice(4)))
    const o = row(setKey(setOf(subject)))
    if (subject.startsWith('org:')) o.flags |= ORG
    if (subject.startsWith('from:')) o.flags |= ELSEWHERE
    return o
  }
  // Keys
  for (const id of new Set<string>([...regs.devices, ...regs.accounts.keys(), ...regs.keyringScopes.keys(), ...regs.revoked.keys(), ...[...regs.worksFor.keys(), ...regs.banned].filter(s => s.startsWith('pid:')).map(s => s.slice(4))])) {
    const o = row(keyKey(id)), account = regs.accounts.get(id as never), scope = regs.keyringScopes.get(id as never), lacks = withheldFrom(regs, `pid:${id}`), works = regs.worksFor.get(`pid:${id}`)
    if (regs.devices.has(id as never)) o.flags |= JOINED
    if (regs.revoked.has(id as never)) o.flags |= GONE
    if (regs.banned.has(`pid:${id}`)) o.flags |= BANNED
    if (id === genesis.creator) o.flags |= FOUNDER
    if (lacks !== null) o.flags |= lacks.has('admit') ? UNCONFIRMED : KEPT
    if (works !== undefined) { o.flags |= LENT; if (works.person !== undefined) o.whose = personId(works.person) }
    else if (account !== undefined) { o.flags |= ACTS; o.whose = personId(account); rowOf(accountSubject(account)) }
    const back = regs.returned.get(id as never)
    if (back !== undefined && !regs.revoked.has(id as never)) o.came = [keyId(back.keyringHex), back.atMs ?? -1]
    if (scope !== undefined) {
      o.flags |= KEYRING
      o.sets.push([setOf(`keyring:${scope}`), NEVER])
      const of = regs.keyringOwners.get(id as never)?.accountId
      if (of !== undefined) o.whose = personId(of)
    }
  }
  // People
  for (const account of regs.removedPeople.keys()) rowOf(accountSubject(account)).flags |= GONE
  for (const s of regs.banned) if (s.startsWith('acct:')) rowOf(s).flags |= BANNED
  if (genesis.creatorAccountId !== undefined) rowOf(accountSubject(genesis.creatorAccountId)).flags |= FOUNDER
  for (const [subject, { person }] of regs.worksFor) if (subject.startsWith('acct:')) { const o = rowOf(subject); o.flags |= LENT; if (person !== undefined) o.whose = personId(person) }
  for (const [account, orgs] of regs.joinGroups) for (const g of orgs) { rowOf(`org:${g}`); rowOf(accountSubject(account)).sets.push([setOf(`org:${g}`), NEVER]) }
  // Powers and members
  const give = (o: Own, role: string, target: string, until: number): void => {
    const caps = regs.roleDefs.get(role)?.caps ?? [], place = placeOf(target)
    o.may.push([maskOf(caps), 0, until, place])
    for (const cap of caps) if (!isRuntimeCapability(cap)) o.may.push([place === '/' ? maskOf(caps) & 1 << word('govern') : 0, word(cap), until, place])
  }
  for (const g of regs.grants.values()) give(rowOf(g.subject === SIGNED_IN && g.target === PAGE ? VISITORS : g.subject), g.role, g.target, g.untilMs ?? NEVER)
  for (const m of regs.groupMembers.values()) { rowOf(m.group); rowOf(m.member).sets.push([setOf(m.group), m.untilMs ?? NEVER]) }
  for (const [id, invite] of regs.invites) if (!invite.revoked && invite.expiresAtMs > nowMs) { const o = rowOf(`invite ${id}`); o.flags |= INVITATION; give(o, invite.role, PAGE, NEVER) }
  // A key that acts for a person has nothing of its own: named as an approver it stands for them
  const speaker = (s: string): string => { const a = s.startsWith('pid:') ? regs.accounts.get(s.slice(4) as never) : undefined; return a === undefined ? s : accountSubject(a) }
  // Rules
  const rules = new Map<string, RuleRow[]>()
  const rule = (place: string, r: RuleRow): void => { const at = rules.get(place); if (at === undefined) rules.set(place, [r]); else at.push(r) }
  const starts = beginnings(regs, [...targetsOf(regs), ...alsoTargets])
  for (const d of starts) rule(placeOf(topicTarget(d)), { kind: 1, words: ALL_WORDS, apps: true, ways: [[0], [2], ...(regs.settings.has(`${d.slice(0, Math.max(0, d.lastIndexOf('/')))}/*`) ? [[3] as const] : [])] })
  for (const cut of regs.cuts) {
    const topic = cut.startsWith('topic:') ? cut.slice(6) : undefined, read = cut.startsWith('keys:') || (topic !== undefined && isPrivate(regs, regs.domainOf(topic)))
    rule(placeOf(cut), { kind: 0, words: read ? ALL_WORDS : ALL_WORDS & ~1, apps: true, ways: [[0], [1]] })
  }
  if (regs.admissionMode === 'approval') rule('/', { kind: 0, words: ENTER, apps: false, ways: [...(regs.approvalScope === 'every' ? [] : [[6] as const]), [5, word('admit'), 1, 0, 0]] })
  if (regs.quorum !== null) {
    const { approvers, need = regs.signers.need ?? 1 } = regs.quorum, [n, of] = Array.isArray(need) ? need as [number, number] : [need as number, 0]
    const list = approvers === 'signers' ? 'signers' : typeof approvers === 'string' && !approvers.startsWith('holders:') && !isSomebody(approvers) ? approvers : 'approvers'
    const holders = typeof approvers === 'string' ? (approvers.startsWith('holders:') ? [approvers] : []) : approvers.filter(a => a.startsWith('holders:'))
    if (list === 'approvers' && typeof approvers !== 'string') for (const a of approvers) if (!a.startsWith('holders:')) rowOf(speaker(a)).sets.push([setOf('approvers'), NEVER])
    if (list === 'approvers' && typeof approvers === 'string' && isSomebody(approvers)) rowOf(speaker(approvers)).sets.push([setOf('approvers'), NEVER])
    if (list === 'signers') for (const d of new Set(Object.keys(regs.signers.devices).map(k => { const a = regs.accounts.get(k as never); return a === undefined ? `pid:${k}` : accountSubject(a) }))) rowOf(d).sets.push([setOf('signers'), NEVER])
    const ways: WayRow[] = [...holders.map((h): WayRow => [5, word(h.slice(8)), n, of, 1]), ...(holders.length === 0 || (typeof approvers !== 'string' && approvers.length > holders.length) ? [[4, setOf(list), n, of, 1] as const] : [])]
    const caps = decidedCaps(regs.quorum)
    if (caps.length > 0) rule('/', { kind: 0, words: maskOf(caps), apps: false, ways })
    for (const s of regs.quorum.gated.filter(isGatedSubject)) for (const name of s === SIGNED_IN ? [s, VISITORS] : [s]) rule(setPlace(setOf(name)), { kind: 0, words: 1 << word('admit'), apps: false, ways })
  }
  if (regs.isSealed('govern', PAGE)) rule('/', { kind: 0, words: 1 << word('govern'), apps: false, ways: [] })
  // (who may seal a role isn't told by these rows: a role stands in them as what it gives)
  if (regs.seals.has(`govern:${PAGE}`)) rule('/', { kind: 0, words: 1 << word('admit') | 1 << word('govern'), apps: false, ways: [] })
  for (const s of regs.seals) if (s.startsWith('grants:')) rule(placeOf(s.slice(7)), { kind: 0, words: 1 << word('admit'), apps: false, ways: [] })
  const rows = encode(own, rules)
  // Which topic says things of its own; what they are is looked at where they are kept
  for (const d of starts) { const { by: _, ...says } = regs.settings.get(d) ?? {}; rows.set(`\x08${placeOf(topicTarget(d))}`, String.fromCharCode(1 | (Object.values(says).some(v => v !== undefined) ? 2 : 0))) }
  return rows
}
const isPrivate = (regs: AuthorityRegisters, domain: string): boolean => {
  const segments = regs.domainPrivacy.get(domain) as readonly { readonly from: number; readonly privacy: { readonly content?: unknown } }[] | undefined
  const now = segments?.filter(s => s.from <= regs.timeMs).at(-1) ?? segments?.[0]
  return (now?.privacy.content ?? 'public') !== 'public'
}
function encode(own: ReadonlyMap<string, Own>, rules: ReadonlyMap<string, readonly RuleRow[]>): Rows {
  const rows: Rows = new Map(), held = new Map<string, number>()
  for (const [key, o] of own) {
    // The same rows in the same order, however they came about
    o.sets.sort((a, b) => a[0] - b[0])
    o.may.sort((a, b) => (a[3] < b[3] ? -1 : a[3] > b[3] ? 1 : a[0] - b[0] || a[1] - b[1] || a[2] - b[2]))
    const out = new Out().u16(o.flags).u8((o.whose === undefined ? 0 : 1) | (o.came === undefined ? 0 : 2)).raw(o.whose ?? '')
    if (o.came !== undefined) out.raw(o.came[0]).u64(o.came[1])
    out.u16(o.sets.length)
    for (const [s, until] of o.sets) out.u32(s).u64(until)
    out.u16(o.may.length)
    for (const [w, app, until, place] of o.may) {
      out.u32(w).u32(app).u64(until).u8(0).name(place)
      for (const n of [...Array.from({ length: 11 }, (_, i) => i).filter(i => w >> i & 1), ...(app === 0 ? [] : [app])]) { const k = `\x04${place}\0${new Out().u32(n).done()}`; held.set(k, (held.get(k) ?? 0) + 1) }
    }
    if (o.flags === 0 && o.whose === undefined && o.sets.length + o.may.length === 0) continue
    rows.set(key, out.done())
    // What the module keeps beside them (index.rs)
    for (const [s] of o.sets) rows.set(`\x05${new Out().u32(s).done()}${key.slice(1)}`, '')
    for (const p of o.may) { rows.set(`\x06${p[3]}\0${key.slice(1)}`, ''); if (p[3] === '/' && p[0] >> 6 & 1) rows.set(`\x06/ govern\0${key.slice(1)}`, '') }
    for (const [kind, set] of [[ORG, 4], [INVITATION, 5]] as const) if ((o.flags & kind) !== 0) rows.set(`\x05${new Out().u32(set).done()}${key.slice(1)}`, '')
    if (key[1] === '\x03' && o.whose !== undefined) rows.set(`\x07${o.whose}${key.slice(2)}`, '')
  }
  for (const [place, r] of rules) {
    const sorted = [...r].sort((a, b) => a.kind - b.kind || a.words - b.words || (JSON.stringify(a.ways) < JSON.stringify(b.ways) ? -1 : 1))
    rows.set(`\x02${place}`, ruleRow(sorted))
    if (r.some(x => x.ways.some(w => w.length > 1))) rows.set(`\x03${place}`, '')
  }
  for (const [k, n] of held) rows.set(k, new Out().u32(n).done())
  return rows
}
