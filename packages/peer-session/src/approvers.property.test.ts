import { expect, it } from 'vitest'
import { PAGE, GUEST } from '@chronolog/authority'
import { can, capsOf } from './authority-rights.js'
import { bytesToHex } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import { admitAs, grant, lend, member, page, pid, expectReplay, quorumRule } from './authority-page.fixture.js'
import { proposalIdOf } from './authority-registers.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { createLogIdentity } from './log-session.js'
import { ruleStatement } from './log-session-rules.js'

/** A generator with a seed, so that a page that fails can be made again. */
const random = (seed: number) => () => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32 }
const [TEAM, PLANS] = ['grp:team', 'topic:team']
const role = (name: string, caps: readonly string[]): AuthorityAssertion => ({ relation: 'words', at: '/', name, may: [...[...caps].sort()].sort() })

/**
 * Pages where three of four approvers let people in and govern, each with rights of their own, and a device that waits. Whom a proposal lets in follows from who agreed, and not from who proposed it or
 * who came last. The model says it with `can` alone: one of those who agreed may let people in, has all that the newcomer has and all that they are given.
 */
it('lets somebody in where one of those who agreed may, whoever proposed it, and says the same of who did it', async () => {
  const seen = { in: 0, refused: 0, byAnother: 0 }
  for (let seed = 1; seed <= 60; seed++) {
    await new Promise<void>(done => { setImmediate(done) })
    const next = random(seed), chance = (p: number) => next() < p, pick = <T>(of: readonly T[]): T => of[Math.floor(next() * of.length)]!
    const some = (p: number) => ['write', 'bind', 'moderate', 'admit'].filter(() => chance(p))
    const people = ['ann', 'ben', 'cem', 'dee'].map(name => ({ name, device: createLogIdentity() })), helper = createLogIdentity(), comes = createLogIdentity()
    const p = page()
    const roles = people.map(({ name }) => role(name, ['read', ...some(0.6)])), given = ['read', ...some(0.35)], gated = chance(0.3) ? ['admit', 'govern'] : ['govern']
    p.ok(p.owner, [...roles, role('comes', given), role('there', ['write'])])
    for (const { name, device } of people) p.ok(p.owner, [...admitAs(device.publicKeyHex, name, name), member('grp:approvers', `acct:${name}`)])
    if (chance(0.4)) p.ok(p.owner, [member(TEAM, 'acct:eve'), grant(TEAM, 'there', PLANS)])
    for (const { name } of people) if (chance(0.4)) p.ok(p.owner, [grant(`acct:${name}`, 'there', PLANS)])
    // What works for an approver agrees to nothing. Only who answers for an agent gives it its key, so Ann makes it
    p.ok(people[0]!.device, lend(helper, 'ann', ['reader']))
    p.ok(p.owner, [ruleStatement(quorumRule(3, { of: ['grp:approvers'], may: ['enter', ...gated] }))])
    expect(p.join(comes, 'eve')).toMatchObject({ ok: true })
    const before = p.regs(), asks = { relation: 'answer_join', key: comes.id, yes: true, gives: [{ who: GUEST, may: ['role:comes'], at: '/' }] } as const, state = p.state(), at = p.now(), eve = 'acct:eve'
    expect(before.joinRequests.has(comes.id)).toBe(true)
    const may = ({ device }: (typeof people)[number]): boolean => {
      const holds = (cap: string, target: string) => can(state, pid(device), cap, target, at) || (target === PAGE && gated.includes(cap))
      return holds('admit', PAGE) && given.every(cap => holds(cap, PAGE)) && [PAGE, PLANS].every(target => capsOf(state, eve, target, at).every(cap => holds(cap, target)))
    }
    const agree = people.filter(() => chance(0.85)).slice(0, 3)
    if (agree.length < 3) continue
    // One of them is back by a recovery code: whom they let in is marked with it, so it can be seen who did it
    const able = agree.filter(may), back = chance(0.6) ? pick(able.length > 0 ? able : agree) : undefined, code = createLogIdentity().id, course = before.clone(), outcomes = new Set<string>()
    // One proposal, voted on in each order: what it gives is named by it, so another one would give the same under other names
    const nonce = pick(['a', 'b']).repeat(32), id = proposalIdOf(p.genesis.logId, nonce, [asks])
    if (back !== undefined) course.returned.set(back.device.id, { keyringHex: code })
    for (const turn of [0, 1, 2]) {
      const order = [...agree.slice(turn), ...agree.slice(0, turn)]
      if (chance(0.5)) order.reverse()
      const twin = p.fork(course)
      const voice: AuthorityAssertion = { relation: 'voice', proposalId: id, says: 'yes' }
      const results = order.map(({ device }, i) => {
        if (i === 1) expect(twin.submit(helper, [voice]).ok).toBe(false)
        return twin.submit(device, [i === 0 ? { relation: 'propose', nonce, expiresAtMs: twin.now() + 1e7, assertions: [asks] } : voice])
      })
      // Where nobody who counts could ever do it, it is refused when proposed
      expect(results.map(r => r.ok)).toEqual(people.some(may) ? [true, true, able.length > 0] : [false, false, false])
      const now = twin.regs(), by = able.map(a => a.device.id).sort()[0]
      expect([now.devices.has(comes.id), now.returned.get(comes.id)?.keyringHex]).toEqual([able.length > 0, able.length > 0 && by === back?.device.id ? code : undefined])
      seen[able.length > 0 ? 'in' : 'refused'] += 1
      if (able.length === 0) continue
      if (!able.includes(order[0]!)) seen.byAnother += 1
      const { returned, powers, accounts, devices, proposals, joinRequests } = now.toRecord()
      outcomes.add(bytesToHex(encodeKernelCbor([returned, powers, accounts, devices, proposals, joinRequests])))
      if (back === undefined) expectReplay(twin)
    }
    expect(outcomes.size).toBeLessThanOrEqual(1)
  }
  expect(Math.min(seen.in, seen.refused, seen.byAnother)).toBeGreaterThan(5)
}, 120_000)
