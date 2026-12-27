/** Random pages and random changes to them, each judged by today's code and by the module (`compare.ts` looks on). */
import { QUICKJS_INTERPRETER_REF } from '../../packages/peer-session/src/program-registry.ts'
import { ANYONE, directCohort, isSomebody, jobCohort, PAGE, SIGNED_IN, UNNAMED, STANDARD_AUTHORITY_RULES_REF, STANDARD_ROLES_REF } from '@chronolog/authority'
import { expect, test } from 'vitest'
import { applyAuthorityEntry, AuthorityRegisters, createAuthorityEntry, evaluationOf, type AuthorityAssertion, type AuthorityGenesis } from '../../packages/peer-session/src/datalog-authority.ts'
import { wholeCheck } from '../../packages/peer-session/src/authority-page.fixture.ts'
import { numberCohorts } from '../../packages/peer-session/src/authority-seats.ts'
import { createLogIdentity } from '../../packages/peer-session/src/log-session.ts'
import { genesisSigners } from '../../packages/peer-session/src/authority-signers.ts'

let seed = 0
const random = (n: number): number => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ seed >>> 15, 1 | seed); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) % n }
const pick = <T>(xs: readonly T[]): T => xs[random(xs.length)]!
const some = <T>(xs: readonly T[], most: number): T[] => Array.from({ length: random(most + 1) }, () => pick(xs))

const NOW = 1_000_000_000, LATER = [NOW + 10, NOW + 20, NOW - 5], LOG = 'd'.repeat(64)
const PLACES = ['a', 'a/b', 'a/b/c', 'a/d', 'e', 'e/f', 'a/*', 'a/b/*', 'e/*'].map(t => `topic:${t}`), GROUPS = ['grp:g', 'grp:h', 'grp:i', 'grp:j']
const OWN = ['x', 'y'], CAPS = ['read', 'write', 'introduce', 'admit', 'bind', 'govern', 'moderate', 'shop.sell'], ROLES = ['owner', 'admin', 'writer', 'reader', 'courier', ...OWN]
const devices = Array.from({ length: 9 }, () => createLogIdentity()), owner = devices[0]!, fresh = Array.from({ length: 3 }, () => createLogIdentity())
const genesis: AuthorityGenesis = {
  logId: LOG, creator: owner.id, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'owner', authorityRules: STANDARD_AUTHORITY_RULES_REF, roles: STANDARD_ROLES_REF, interpreter: QUICKJS_INTERPRETER_REF, grants: [], trustedIssuers: [], maxAttestationSkewMs: 300_000,
}
// Device 1 and 2 are one person's; 7 has no account
const ACCOUNTS = ['owner', 'ann', 'ann', 'ben', 'cat', 'dan', 'eve'], PEOPLE = ['acct:ann', 'acct:ben', 'acct:cat', 'acct:dan', 'acct:eve', `pid:${devices[7]!.id}`], JOB = 'job1'
const until = (): number | undefined => (random(3) === 0 ? pick(LATER) : undefined)
const maybe = (untilMs: number | undefined): { untilMs?: number } => (untilMs === undefined ? {} : { untilMs })
const roleCaps = (): string[] => [...new Set(some(CAPS, 5))].sort()

/** `plain`: neither a quorum nor seals nor what works for somebody. */
function randomPage(plain: boolean): AuthorityRegisters {
  const regs = AuthorityRegisters.initial(genesis)
  regs.timeMs = NOW - 1
  devices.slice(0, 8).forEach((d, i) => { regs.devices.add(d.id); if (ACCOUNTS[i] !== undefined) { regs.accounts.set(d.id, ACCOUNTS[i]); regs.settledJoins.set(d.id, i === 0 || random(8) !== 0) } })
  if (random(8) === 0) regs.revoked.set(devices[1 + random(6)]!.id, { byHex: owner.id, atMs: 1, keys: 0 } as never)
  if (random(8) === 0) regs.banned.add(pick(PEOPLE))
  const put = (subject: string, role: string, target: string, untilMs?: number): void => {
    regs.grants.set([subject, role, target].join('\0'), { subject, role, target, ...maybe(untilMs) })
  }
  for (const name of OWN) regs.roleDefs.set(name, { name, label: name, caps: roleCaps() })
  for (let i = 1 + random(3); i > 0; i--) put(pick([...PEOPLE, ...GROUPS]), pick(['admin', 'admin', 'owner', 'x']), random(4) === 0 ? pick(PLACES) : PAGE, until())
  for (let i = 1 + random(7); i > 0; i--) put(pick([...PEOPLE, ...GROUPS, ...GROUPS, SIGNED_IN, ANYONE]), pick(ROLES), random(3) === 0 ? PAGE : pick(PLACES), until())
  for (let i = random(9); i > 0; i--) { const g = random(4), member = pick([...PEOPLE, ...PEOPLE, SIGNED_IN, ...GROUPS.slice(0, g)]); regs.groupMembers.set(`${GROUPS[g]}\0${member}`, { group: GROUPS[g]!, member, ...maybe(until()) }) }
  for (const cut of some(PLACES, 2)) regs.cuts.add(cut)
  if (random(3) === 0) regs.invites.set('1'.repeat(64), { publicKeyHex: '', role: pick(ROLES), maxUses: 3, madeAtMs: 1, expiresAtMs: NOW + 100, uses: 0, revoked: false, redeemers: [], waiting: [] })
  if (random(4) === 0) { regs.admissionMode = 'approval'; regs.approvalScope = pick(['unnamed', 'every'] as const) }
  if (!plain) {
    if (random(2) === 0) regs.quorum = { gated: [...new Set([pick(['govern', 'admit', 'moderate']), ...some(['govern', '@anyone', '@signed-in', '@invite'], 2)])].sort(), approvers: pick(['holders:govern', 'holders:admit', 'grp:g', ['acct:ann', 'acct:ben', 'acct:cat']]), need: pick([1, 2, 2, [2, 3]]) } as never
    if (random(2) === 0) { const key = `pid:${devices[8]!.id}`; regs.devices.add(devices[8]!.id); regs.worksFor.set(key, { person: pick(['ann', 'ben']), by: owner.id }); put(key, pick(ROLES), random(2) === 0 ? PAGE : pick(PLACES), until()) }
    if (random(3) === 0) { put(`acct:${JOB}`, pick(ROLES), PAGE); regs.worksFor.set(`acct:${JOB}`, { person: pick(['ann', 'ben']) }) }
    if (random(4) === 0) regs.seals.add(pick(['govern:page', 'grants:page', `grants:${pick(PLACES)}`]))
  }
  numberCohorts(regs.cohorts, [...[...regs.grants.values()].filter(g => isSomebody(g.subject)).map(g => directCohort(g.role, g.target)), ...GROUPS, SIGNED_IN, UNNAMED, jobCohort(JOB)])
  return regs
}
function randomSaid(regs: AuthorityRegisters): AuthorityAssertion {
  const g = random(4), subject = (): string => pick([...PEOPLE, ...PEOPLE, ...GROUPS, SIGNED_IN, ANYONE, ...(regs.worksFor.size > 0 ? [...regs.worksFor.keys()] : [])]), target = (): string => (random(2) === 0 ? PAGE : pick(PLACES))
  switch (random(16)) {
    case 0: case 1: case 2: return { relation: 'grant', subject: subject(), role: pick(ROLES), target: target(), ...maybe(until()) }
    case 3: { // Another end of what somebody has
      const held = pick([...regs.grants.values()]); return { relation: 'grant', subject: held.subject, role: held.role, target: held.target, ...maybe(until()) }
    }
    case 4: case 5: { const held = pick([...regs.grants.values()]); return { relation: 'revoke_grant', subject: held.subject, role: held.role, target: held.target } }
    case 6: case 7: case 8: return { relation: 'group_member', group: GROUPS[g]!, member: pick([...PEOPLE, ...PEOPLE, SIGNED_IN, ANYONE, ...GROUPS.slice(0, g)]), ...maybe(until()) }
    case 9: { const in_ = [...regs.groupMembers.values()]; if (in_.length === 0) return { relation: 'target_policy', target: pick(PLACES), inherit: true }; const m = pick(in_); return { relation: 'group_member', group: m.group, member: m.member, remove: true } }
    case 10: return { relation: 'target_policy', target: regs.cuts.size > 0 && random(2) === 0 ? pick([...regs.cuts]) : pick(PLACES), inherit: random(2) === 0 }
    case 11: { const name = pick(OWN), caps = new Set(regs.roleDefs.get(name)!.caps); for (const c of some(CAPS, 2)) if (caps.has(c)) caps.delete(c); else caps.add(c); return { relation: 'role', name, label: name, caps: [...caps].sort() } }
    case 12: return pick<AuthorityAssertion>([{ relation: 'admission_mode', mode: pick(['attested', 'approval']) }, { relation: 'approval_scope', scope: pick(['unnamed', 'every']) }, { relation: 'capability', name: 'shop.sell', label: 'sell', defaultRoles: [pick(OWN)] }])
    case 13: { const d = pick([...devices.slice(0, 8), ...fresh]), account = pick([undefined, 'ann', 'ben', 'cat', 'new']); return { relation: 'admit', principalHex: d.id, ...(account === undefined ? {} : { accountId: account }) } }
    case 14: return pick<AuthorityAssertion>([{ relation: 'revoke_device', principalHex: pick(devices.slice(0, 8)).id }, { relation: 'remove_person', accountId: pick(['ann', 'ben', 'cat', 'dan']) }, { relation: 'ban', subject: pick(PEOPLE), banned: random(2) === 0 }])
    default: if (random(3) === 0) return { relation: 'invite', publicKeyHex: pick(devices).publicKeyHex, role: pick(ROLES), maxUses: 2, expiresAtMs: NOW + 1_000 }
      return regs.invites.size > 0 && random(2) === 0 ? { relation: 'revoke_invite', inviteId: '1'.repeat(64) } : { relation: 'seal', action: pick(['grants', 'govern']), resource: PAGE }
  }
}

const from = Number(process.env['RIGHTS_SEED'] ?? 1), pages = Number(process.env['RIGHTS_PAGES'] ?? 200)
/** Which page it is, for the records: `RIGHTS_SEED=<page> RIGHTS_PAGES=1` makes the same one again. */
const page = globalThis as { rightsPage?: number }
test.each([true, false])('random changes, plain: %s', async plain => {
  let made = 0
  for (let i = 0; i < pages; i++) {
    seed = (from + i) * 7919 + (plain ? 0 : 1)
    page.rightsPage = from + i
    // The runner wants to hear from it now and then
    await new Promise(r => setImmediate(r))
    const regs = randomPage(plain)
    for (let k = 0; k < 14; k++) {
      const author = pick(devices.slice(0, 9)), assertions = Array.from({ length: random(3) === 0 ? 2 + random(2) : 1 }, () => randomSaid(regs))
      const said = createAuthorityEntry({ logId: LOG, author, authorTimeMs: NOW, assertions }).said
      const res = applyAuthorityEntry(genesis, regs, evaluationOf(genesis, regs), said, NOW, undefined, wholeCheck)
      if (res.ok) made++
    }
  }
  expect(made).toBeGreaterThan(0)
})
