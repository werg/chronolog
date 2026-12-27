/** Every change that today's code judges, judged by the module too, and by neither of them: who has what afterwards that they hadn't, and does the author have it. */
import { appendFileSync } from 'node:fs'
import { join } from 'node:path'
import { bytesToHex } from '@chronolog/canonical'
import { accountSubject, NEVER, PAGE, rightUntil } from '@chronolog/authority'
import { authorityStateOf, type AuthorityApplyResult, type AuthorityGenesis, type AuthorityRegisters } from '../../packages/peer-session/src/datalog-authority.ts'
import { editsOf, Judge, type Asked, type Fact } from './judge.ts'
import { keyId, ORG, Out, personId, placeOf, rowsOf, setOf, targetsOf, word } from './rows.ts'

interface Said { readonly relation: string; readonly [k: string]: unknown }
interface Seen {
  readonly genesis: AuthorityGenesis; readonly regs: AuthorityRegisters; readonly entry: { readonly by: string; readonly along: readonly Uint8Array[]; readonly shown: readonly unknown[] }
  readonly assertions: readonly Said[]; readonly nowMs: number; readonly trying: boolean; readonly result: AuthorityApplyResult
  readonly force: () => { readonly result: AuthorityApplyResult | null; readonly codes: readonly string[] }
}
export interface Line {
  readonly test: string; readonly says: string; readonly today: string; readonly now: string; readonly what?: string | undefined
  readonly gain?: string | undefined; readonly loss?: string | undefined; readonly note?: string | undefined; readonly detail?: string | undefined; readonly by?: string; readonly ms?: number
}
const RIGHTS = new Set(['AUTHORITY_UNAUTHORIZED', 'AUTHORITY_UNCONFIRMED', 'AUTHORITY_QUORUM_REQUIRED', 'AUTHORITY_SEALED', 'AUTHORITY_DEVICE_RETURNED', 'APPROVAL_REQUIRED', 'AUTHORITY_OLDER_KEY', 'AUTHORITY_UNGOVERNABLE', 'AUTHORITY_QUORUM_LOCKOUT'])
/** What isn't decided by who has which right: steps of who signs, a word from guardians, rules of the log's own. */
const OTHERS = new Set(['recover', 'recovery_request', 'recovery_share', 'signers_ask', 'signers_say', 'signers', 'issuers', 'authority_rules', 'guardians'])

const judge = new Judge()
const STRANGER = 'f'.repeat(64), NEWCOMER = 'acct:nobody.has.this.name'
export const counts: Record<string, number> = {}
const count = (k: string): void => { counts[k] = (counts[k] ?? 0) + 1 }

const asText = (a: Said): string => JSON.stringify(a, (k, v: unknown) => (typeof v === 'string' && /^(?:pid:)?[0-9a-f]{64,}$/u.test(v) ? `${v.slice(0, v.startsWith('pid:') ? 10 : 6)}…` : typeof v === 'string' && v.length > 60 ? `${v.slice(0, 20)}…` : v))

/** Whom and where to look: all people and keys of both sides, somebody new, and all places that something is said of, with one below each. */
const MOST = 40

export function lookAt(a: AuthorityRegisters, b: AuthorityRegisters): { readonly who: readonly string[]; readonly targets: readonly string[]; readonly caps: readonly string[] } {
  const who = new Set<string>([`pid:${STRANGER}`, NEWCOMER]), targets = new Set<string>([PAGE, 'topic:nowhere.else']), caps = new Set<string>()
  for (const r of [a, b]) {
    for (const d of [...r.devices, ...r.accounts.keys()]) who.add(`pid:${d}`)
    for (const d of r.accounts.values()) who.add(accountSubject(d))
    for (const g of r.grants.values()) if (g.subject.startsWith('acct:') || g.subject.startsWith('pid:')) who.add(g.subject)
    for (const m of r.groupMembers.values()) if (m.member.startsWith('acct:') || m.member.startsWith('pid:')) who.add(m.member)
    for (const t of targetsOf(r)) { targets.add(t); if (t.startsWith('topic:') && !t.endsWith('*') && t !== 'topic:/') { targets.add(`${t}/zz`); targets.add(`${t}/zz/yy`) } }
    for (const d of r.roleDefs.values()) for (const c of d.caps) caps.add(c)
  }
  targets.delete('topic:/'); targets.delete('topic:/*')
  // Of very many people the first and the last ones
  const all = [...who], few = all.length <= MOST ? all : [...all.slice(0, MOST / 2), ...all.slice(-MOST / 2)]
  return { who: few, targets: [...targets].slice(0, MOST), caps: [...caps] }
}
const whoKey = (s: string): string => (s.startsWith('acct:') ? `\x02${personId(s.slice(5))}` : `\x03${keyId(s.slice(4))}`)

const sameSeen = new WeakSet<AuthorityRegisters>()
/** Whether the rows say the same of everybody as today's evaluator. */
function compareStates(genesis: AuthorityGenesis, regs: AuthorityRegisters, test: string, out: (l: Line) => void): void {
  if (sameSeen.has(regs) || (process.env['RIGHTS_STATES'] !== undefined && counts['changes']! % Number(process.env['RIGHTS_STATES']) !== 0)) return
  sameSeen.add(regs)
  const { who, targets, caps } = lookAt(regs, regs), state = authorityStateOf(genesis, regs), rows = rowsOf(genesis, regs, targets)
  judge.over(rows)
  // Who may, from the module's own lists, is whoever may when asked one by one
  if (who.length < MOST) for (const t of targets) for (const c of ['read', 'govern']) {
    const all = judge.holders(word(c), regs.timeMs, placeOf(t))
    for (const w of who) {
      if (w.startsWith('pid:') && regs.accounts.has(w.slice(4) as never)) continue
      const until = judge.may(whoKey(w), word(c), placeOf(t)), open = [1, 2, 3].some(n => (all.get(`\x01${String.fromCharCode(n)}\0\0\0`) ?? -1) >= regs.timeMs)
      count('holders looked up')
      if (all.get(whoKey(w)) !== (until < regs.timeMs ? undefined : until) && !(open && !all.has(whoKey(w)))) { count('holders that differ'); out({ test, says: 'holders', today: String(until), now: String(all.get(whoKey(w))), what: `${w.slice(0, 14)} ${c} on ${t}`, detail: describe(regs) }) }
    }
  }
  for (const w of who) for (const t of targets) for (const c of caps) {
    const today = rightUntil(state, w, c, t), now = judge.may(whoKey(w), word(c), placeOf(t))
    count('rights compared')
    if (today !== now) { count('rights that differ'); out({ test, says: 'state', today: String(today), now: String(now), what: `${w.slice(0, 14)} ${c} on ${t}`, detail: describe(regs) }) }
  }
}
export const describe = (regs: AuthorityRegisters): string => JSON.stringify({
  grants: [...regs.grants.values()].map(g => `${g.subject.slice(0, 16)} ${g.role}@${g.target}${g.untilMs === undefined ? '' : ` until ${g.untilMs}`}`), members: [...regs.groupMembers.values()].map(m => `${m.member.slice(0, 16)} in ${m.group}${m.untilMs === undefined ? '' : ` until ${m.untilMs}`}`),
  roles: [...regs.roleDefs.values()].filter(d => !['owner', 'admin', 'writer', 'reader', 'visitor', 'courier'].includes(d.name)).map(d => `${d.name}: ${d.caps.join(' ')}`), cuts: [...regs.cuts], seals: [...regs.seals], out: [...regs.banned].map(b => String(b).slice(0, 14)), settings: [...regs.settings.keys()], quorum: regs.quorum, accounts: [...regs.accounts].map(([k, a]) => `${k.slice(0, 6)}=${a}${regs.settledJoins.get(k) === false ? '?' : ''}`), invites: [...regs.invites.values()].filter(i => !i.revoked).map(i => i.role), works: [...regs.worksFor].map(([k, w]) => `${k.slice(0, 10)}>${w.person ?? ''}`), mode: `${regs.admissionMode} ${regs.approvalScope}`,
})

export function look(c: Seen, test: string, write: (l: Line) => void): void {
  const { genesis, regs, entry, assertions, nowMs: at, result } = c
  if (c.trying) return
  count('changes')
  const says = assertions.map(a => a.relation).join('+')
  if (!result.ok && !RIGHTS.has(result.code)) { count('refused for its form or its proof'); return }
  if (assertions.some(a => OTHERS.has(a.relation))) { count('steps of signers, guardians, issuers or own rules'); return }
  if (regs.authorityRules.length > 1 || regs.authorityRules[0]?.rules !== genesis.authorityRules || regs.authorityRules[0]?.hooks !== undefined) { count('a log with rules of its own'); return }
  let next: AuthorityRegisters, codes: readonly string[] = []
  if (result.ok) next = result.registers
  else {
    try {
      const forced = c.force()
      if (forced.result === null || !forced.result.ok) { count(`could not be made anyway`); write({ test, says, today: result.code, now: '-', note: `unforced ${forced.result === null ? '' : (forced.result as { code: string }).code}` }); return }
      ;({ codes } = forced)
      next = forced.result.registers
    } catch (error) { count('could not be made anyway'); write({ test, says, today: result.code, now: '-', note: `threw ${String(error).slice(0, 80)}` }); return }
  }
  const { who, targets, caps } = lookAt(regs, next)
  compareStates(genesis, regs, test, write)
  const rows = rowsOf(genesis, regs, targets, at), after = rowsOf(genesis, next, targets, at)
  // An organization that nobody is in any more keeps its name: today's registers only have those that are used
  const names = new Set([...rows.keys()].filter(k => k[0] === '\x01' && !after.has(k)))
  for (const [k, v] of rows) if (!after.has(k) && (k[0] === '\x01' && k[1] === '\x01' && v.charCodeAt(1) === ORG >> 8 || k.startsWith('\x05\x04\0\0\0\x01') && names.has(`\x01${k.slice(5)}`))) after.set(k, k[0] === '\x01' ? new Out().u16(ORG).u8(0).u16(0).u16(0).done() : v)
  const edits = editsOf(rows, after)
  if (edits.length === 0) { count(result.ok ? 'no row of rights changes' : 'no row of rights would change'); if (!result.ok) write({ test, says, today: result.code, now: '-', note: 'no rows' }); return }

  // Who did it, and what was shown
  const facts: Fact[] = [], shownFor = new Set<string>()
  let author = entry.by
  // Rows change by a word on a proposal only when it is carried out
  const passes = ['propose', 'voice', 'carry_out', 'outcome'].includes(assertions[0]?.relation ?? ''), gone = [...regs.proposals].filter(([id]) => id === assertions[0]?.['proposalId'])
  if (passes) {
    author = gone[0]?.[1].proposer ?? author
    for (const k of rows.keys()) if (k[0] === '\x03') facts.push(['agreed', k.slice(1)])
  }
  const orgsOf = (account: string, groups: readonly string[]): void => { for (const g of [...groups, ...regs.joinGroups.get(account) ?? []]) facts.push(['shown', `\x02${personId(account)}`, setOf(`org:${g}`)]) }
  const list = passes ? gone.flatMap(([, p]) => p.assertions as unknown as Said[]).concat(assertions.flatMap(a => (a['assertions'] as Said[] | undefined) ?? [])) : assertions
  for (const a of list) {
    if (a.relation === 'join') {
      const account = a['accountId'] as string
      facts.push(['vouched', keyId(author), personId(account)])
      shownFor.add(`pid:${author}`).add(accountSubject(account))
      orgsOf(account, (a['groups'] as string[] | undefined) ?? [])
    } else if (a.relation === 'approve_join' || a.relation === 'admit') {
      const key = a['principalHex'] as string, q = regs.joinRequests.get(key as never)
      if (q?.accountId !== undefined && [undefined, q.accountId].includes(a['accountId'] as string | undefined)) { facts.push(['asked', keyId(key), personId(q.accountId)]); orgsOf(q.accountId, q.groups ?? []) }
    } else if (a.relation === 'redeem') {
      const account = next.accounts.get(author as never)
      const s = account === undefined ? `pid:${author}` : accountSubject(account)
      facts.push(['shown', whoKey(s), setOf(`invite ${a['inviteId'] as string}`)])
      shownFor.add(s).add(`pid:${author}`)
    }
  }
  if (entry.shown.length > 0) {
    for (const m of [...regs.groupMembers.values(), ...next.groupMembers.values()]) if (m.group.startsWith('from:')) { facts.push(['shown', whoKey(m.member), setOf(m.group)]); shownFor.add(m.member); for (const [d, acc] of next.accounts) if (accountSubject(acc) === m.member) shownFor.add(`pid:${d}`) }
    shownFor.add(`pid:${author}`)
  }

  const t0 = performance.now()
  const along = entry.along.map(id => keyId(bytesToHex(id)))
  // Where all that several agreed on is to let people in, it takes one of them who may, whoever it is
  const lets = passes && list.length > 0 && list.every(a => a.relation === 'approve_join')
  const yes = lets ? [...new Set([entry.by, ...gone.flatMap(([, p]) => Object.values(p.voices).filter(v => v.says === 'yes').flatMap(v => v.by as readonly string[]))])].sort() : []
  const ask = (by: string): Asked => ({ author: keyId(by), at, along, facts, edits })
  author = yes.find(by => judge.over(rows).judge(ask(by)).why === 'ok') ?? author
  const said = judge.over(rows).judge(ask(author)), ms = performance.now() - t0
  if (said.why === 'ok') checkMade(c, test, write, ask(author), rows, after)

  // Neither one's word: what everybody has before and after, by today's evaluator
  const was = authorityStateOf(genesis, regs), is = authorityStateOf(genesis, next), by = `pid:${author}`
  const mine = (cap: string, t: string): number => { const own = rightUntil(was, by, cap, t); return cap.includes('.') ? Math.max(own, rightUntil(was, by, 'govern', PAGE)) : own }
  const agreed = passes && regs.quorum !== null ? new Set(regs.quorum.gated) : new Set<string>()
  const me = regs.accounts.get(author as never), myself = new Set([by, ...(me === undefined ? [] : [accountSubject(me), ...[...regs.accounts].filter(([, a]) => a === me).map(([d]) => `pid:${d}`)])])
  let gain: string | undefined, loss: string | undefined
  const looks = result.ok !== (said.why === 'ok') || counts['changes']! % Number(process.env['RIGHTS_TRUTH'] ?? 1) === 0
  if (looks) count('looked at who has what, before and after')
  for (const w of looks ? who : []) {
    const works = regs.worksFor.get(w)?.person ?? next.worksFor.get(w)?.person
    for (const t of targets) for (const cap of caps) {
      const a = rightUntil(was, w, cap, t), b = rightUntil(is, w, cap, t)
      if (a === b) continue
      if (b > a && b >= at && gain === undefined && !shownFor.has(w) && !agreed.has(cap) && mine(cap, t) < b) gain = `${w.slice(0, 14)} ${cap} on ${t} until ${b === NEVER ? 'ever' : b}, author ${mine(cap, t)}`
      if (b < a && a >= at && loss === undefined && !shownFor.has(w) && !agreed.has(cap) && !myself.has(w) && !(works !== undefined && works === me) && mine(cap, t) < at) loss = `${w.slice(0, 14)} ${cap} on ${t}`
    }
  }
  const same = result.ok === (said.why === 'ok')
  count(same ? (result.ok ? 'both allow' : 'both refuse') : result.ok ? 'only today allows' : 'only the new one allows')
  if (result.ok && gain !== undefined) count('today allows somebody to give what they have not')
  if (result.ok && loss !== undefined) count('today allows somebody to take what they have not')
  if (said.why === 'ok' && gain !== undefined) count('THE NEW ONE allows somebody to give what they have not')
  if (said.why === 'ok' && loss !== undefined) count('THE NEW ONE allows somebody to take what they have not')
  if (!same || gain !== undefined || loss !== undefined) write({
    test, says, today: result.ok ? 'ok' : result.code, now: said.why, what: said.what, gain, loss, note: result.ok ? '' : `${codes.join(' ')}: ${result.reason.slice(0, 200)}`, by: `${author.slice(0, 6)}${me === undefined ? '' : `=${me}`}${passes ? ' by proposal' : ''}`, ms,
    detail: `${list.map(asText).join(' ')} ON ${describe(regs)}`,
  })
}
/** What the module writes for a change is what today's registers come to. */
function checkMade(c: Seen, test: string, write: (l: Line) => void, asked: Asked, rows: ReturnType<typeof rowsOf>, after: ReturnType<typeof rowsOf>): void {
  judge.call(Judge.input(asked, true))
  const made = new Map(rows)
  for (const [k, v] of judge.wrote) if (v === undefined) made.delete(k); else made.set(k, plain(k, v))
  count('changes made')
  const wrong = [...new Set([...made.keys(), ...after.keys()])].filter(k => made.get(k) !== after.get(k))
  if (wrong.length > 0) { count('changes made otherwise'); write({ test, says: 'made', today: '', now: '', what: wrong.slice(0, 3).map(k => JSON.stringify(k.slice(0, 40))).join(' '), note: c.assertions.map(a => a.relation).join('+') }) }
}
const plain = (key: string, v: string): string => {
  const b = Buffer.from(v, 'latin1'), wide = [1, 2, 4][(b[0]! & 31) - 24] ?? 0, n = wide === 0 ? b[0]! & 31 : b.readUIntBE(1, wide)
  return key[0] === '\x04' ? String.fromCharCode(n & 255, n >> 8 & 255, n >> 16 & 255, n >>> 24) : v.slice(1 + wide)
}

/** For the tests' processes: what they see goes to files. */
export function record(dir: string, test: () => string): void {
  const file = join(dir, `${process.pid}-${Math.random().toString(36).slice(2)}.jsonl`)
  // Each kind of finding is told in full a few times, and then only counted
  const told = new Map<string, number>()
  const write = (l: Line): void => {
    const kind = l.says === 'state' ? `state ${(l.what ?? '').replace(/^\S+ /u, '')} ${l.today} ${l.now}` : `${l.says} ${l.today} ${l.now}`, n = (told.get(kind) ?? 0) + 1
    told.set(kind, n)
    if (l.says === 'state' && n > 3) return
    appendFileSync(file, `${JSON.stringify(n > 30 ? { ...l, detail: undefined } : { ...l, detail: l.detail?.slice(0, l.says === 'state' ? 6000 : 1500) })}\n`)
  }
  ;(globalThis as { __rights?: unknown }).__rights = {
    busy: false,
    seen: (c: Seen) => { try { look(c, test(), write) } catch (error) { count('the comparison failed'); write({ test: test(), says: c.assertions.map(a => a.relation).join('+'), today: '?', now: '?', note: `FAILED ${(error as Error).stack?.slice(0, 600) ?? ''}` }) } },
    end: () => { appendFileSync(file, `${JSON.stringify({ counts })}\n`); for (const k of Object.keys(counts)) delete counts[k] },
  }
}
