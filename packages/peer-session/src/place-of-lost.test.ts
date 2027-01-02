/** Somebody lost their only phone and has no other key. In their own Home their sign-in does it after the days; every other page asks somebody there (docs/SHOWN.md §1). */
import { PAGE } from '@chronolog/authority'
import { afterEach, expect, it } from 'vitest'
import type { LogApplicationSession } from './log-application.js'
import { LogEntrance } from './log-entrance.js'
import { agree, ruleStatement } from './log-session-rules.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { both, closeAll, grant, says, service, until } from './seats-between-logs.fixture.js'

afterEach(closeAll)

const codeOf = (done: Promise<unknown>): Promise<string> => done.then(() => 'done', (error: unknown) => String((error as { code?: unknown }).code ?? error))

/** Olga's Home, her phone the only key of hers there, and a page of somebody else that goes by it. The phone is gone, and after the days her new one has the Home. */
async function lost(role?: string) {
  const phone = createLogIdentity(), anew = createLogIdentity()
  const all = await both(service(), undefined, { owner: phone, pageOwner: createLogIdentity(), begins: { creatorAccountId: 'olga', signers: { waitMs: 1_000 } } }), { home, page, ann, ben, joins } = all
  for (const who of [ann, ben, phone]) await joins(who)
  await says(page.owner, grant(`pid:${ann.id}`, 'admin'), ...(role === undefined ? [] : [grant(`pid:${phone.id}`, role)]))
  const [a, b] = [await page.device(ann), await page.device(ben)]
  await home.owner.close()
  const n = await home.device(anew)
  await n.join({ accountId: 'olga', attestation: home.host.issueJoinAttestation(home.genesis.logId, { deviceHex: anew.publicKeyHex, accountId: 'olga', issuedAtMs: Date.now() }) })
  await n.sync()
  expect(await n.confirmDevice(anew.id, { lost: [phone.id] })).toMatchObject({ confirmed: false })
  await until(async () => { await n.sync(); return n.takenOver().length }, 1)
  await until(async () => { await n.sync(); return (await n.session.seatFor('home', ['writer'])) !== null }, true)
  const way = (who: LogPrincipalIdentity, app: LogApplicationSession) => new LogEntrance({ host: page.host, logId: page.genesis.logId, identity: who }).join({ seatOf: app.session, source: 'home', audiences: ['writer'] }, app.session.seatSecrets)
  const stands = (cap: string, ...who: LogPrincipalIdentity[]) => { const at = b.session.authority!; return who.map(({ id }) => at.can(id, cap, PAGE, Date.now())) }
  return { ...all, phone, anew, a, b, n, way, stands }
}

it('asks to be in the place of the lost phone, and one yes of an administrator does both', async () => {
  const { home, page, ann, ben, phone, anew, a, b, n, way, stands, joins } = await lost()
  // The new phone is told that this page waits for somebody's yes
  await way(anew, n)
  expect(await new LogEntrance({ host: page.host, logId: page.genesis.logId, identity: anew }).standing()).toMatchObject({ waits: true })
  await b.sync()
  expect(stands('write', phone, anew, ann, ben)).toEqual([true, false, true, true])
  // For whom, and what stands behind it
  await a.sync()
  const step = n.whoSigns().step
  expect(a.joinRequests()).toMatchObject([{ principalHex: anew.id, signIn: { source: 'home', lost: [phone.id], step: { number: step.number, hash: step.hash } } }])
  expect(a.members().some(m => m.principalHex === phone.id)).toBe(true)
  // The lost phone has the key of a group here, so that one needs another once the phone is out
  const group = 'f'.repeat(64), groupIs = () => { const { groups, staleGroups } = b.session.authority!.latest().registers; return [groups.get(group)?.left, staleGroups.has(group)] }
  await says(page.owner, { relation: 'group_epoch', group, epoch: 'b'.repeat(64), pseudonyms: [] })
  await b.sync()
  expect([b.session.authority!.can(phone.id, 'read', `keys:${group}`, Date.now()), groupIs()[1]]).toEqual([true, false])
  const before = groupIs()
  await a.sync()
  // Asked twice is asked once
  expect(await codeOf(way(anew, n))).not.toBe('done')
  await b.sync()
  expect(await codeOf(b.answerJoin(anew.id, true))).toBe('AUTHORITY_UNAUTHORIZED')
  await a.answerJoin(anew.id, true)
  await b.sync()
  expect(stands('write', phone, anew, ann, ben)).toEqual([false, true, true, true])
  expect(groupIs()).not.toEqual(before)
  expect(b.members().find(m => m.principalHex === anew.id)).toMatchObject({ replaces: phone.id })
  expect(b.joinRequests()).toEqual([])
  expect(await codeOf(b.answerJoin(anew.id, true))).toBe('JOIN_REQUEST_UNKNOWN')
  // The page doesn't go by the new phone's word for others until somebody who governs it says so
  const dora = createLogIdentity()
  await says(n, { relation: 'admit', key: dora.id, at: '/' }, grant(`pid:${dora.id}`, 'writer'))
  expect(await codeOf(joins(dora, n))).not.toBe('done')
  await page.owner.sync()
  await page.owner.setSource('home', { logId: home.genesis.logId, from: { number: step.number, hash: step.hash } })
  await joins(dora, n)
  await b.sync()
  expect(stands('write', phone, anew, dora, ann, ben)).toEqual([false, true, true, true, true])
}, 120_000)

it('gives what the lost phone had by name there only by somebody who may give that', async () => {
  const { page, phone, anew, a, b, n, way, stands } = await lost('owner')
  await way(anew, n)
  await a.sync()
  expect(await codeOf(a.answerJoin(anew.id, true))).toBe('AUTHORITY_UNAUTHORIZED')
  await b.sync()
  expect(stands('govern', phone, anew)).toEqual([true, false])
  await page.owner.sync()
  await page.owner.answerJoin(anew.id, true)
  await b.sync()
  expect([stands('govern', phone, anew), stands('write', phone, anew)]).toEqual([[false, true], [false, true]])
}, 120_000)

it('where administrators are made by several, it takes them all', async () => {
  const { page, ann, phone, anew, a, b, n, way, stands } = await lost('admin')
  await says(page.owner, ...[page.owner.id, ann.id].map(id => ({ relation: 'group_member', at: '/', group: 'grp:deciders', member: `pid:${id}` }) as const), ruleStatement({ at: '/', may: ['admit'], ways: [agree({ of: 'grp:deciders', need: 2 })] }))
  await way(anew, n)
  await a.sync()
  expect(a.approvalByProposal(anew.id)).toMatchObject({ accountId: null, threshold: 2 })
  expect(await codeOf(a.answerJoin(anew.id, true))).toBe('AUTHORITY_RULE_ASKS')
  await b.sync()
  expect(stands('write', phone, anew, ann)).toEqual([true, false, true])
  const { proposalId } = await a.propose([{ relation: 'answer_join', key: anew.id, yes: true }])
  await page.owner.sync()
  await page.owner.voice(proposalId, 'yes')
  await b.sync()
  expect([stands('write', phone, anew, ann), stands('admit', phone, anew)]).toEqual([[false, true, true], [false, true]])
}, 120_000)

it('says no, and nothing has changed', async () => {
  const { phone, anew, a, b, n, way, stands } = await lost()
  await way(anew, n)
  await a.sync()
  await a.answerJoin(anew.id, false)
  await b.sync()
  expect([stands('write', phone, anew), b.joinRequests()]).toEqual([[true, false], []])
}, 120_000)

it('names nobody else\'s device as lost', async () => {
  const phone = createLogIdentity(), anew = createLogIdentity(), { home, joins, ann, page } = await both(service(), undefined, { owner: phone, pageOwner: createLogIdentity(), begins: { creatorAccountId: 'olga', signers: { waitMs: 1_000 } } })
  await joins(ann)
  const n = await home.device(anew)
  await n.join({ accountId: 'olga', attestation: home.host.issueJoinAttestation(home.genesis.logId, { deviceHex: anew.publicKeyHex, accountId: 'olga', issuedAtMs: Date.now() }) })
  await n.sync()
  for (const lost of [[ann.id], [phone.id, ann.id]]) expect(await codeOf(n.confirmDevice(anew.id, { lost }))).toBe('AUTHORITY_UNCONFIRMED')
  await page.owner.sync()
  expect([n.signersWaiting(), n.takenOver(), page.owner.joinRequests()]).toEqual([[], [], []])
}, 120_000)
