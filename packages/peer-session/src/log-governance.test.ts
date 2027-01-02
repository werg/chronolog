/** How a log is governed, changed by whoever governs it, step by step, on one log and one genesis (docs/POWERS.md §5). */
import { decidingOf, type Enough } from '@chronolog/authority'
import { utf8 } from '@chronolog/canonical'
import { seedStandardModules } from '@chronolog/materializer/std-modules'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, expect, it } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { agree, type RuleParams } from './log-session-rules.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { decisionTopic, votesBinding, votesTopics } from './votes-binding.js'

const MIN = 60_000, HOUR = 60 * MIN, SLACK = 200
const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })

/** Another way to count: two who say aye, in the topic of the decision itself, and it is decided. */
const AYES = `export default {
  reduce(state, tx) {
    const { ballot } = tx, ayes = state?.ayes ?? []
    if (!ballot || ballot.voter === null || tx.updates[tx.updateIndex].topic !== 'council/' + ballot.vote) return { ok: false, code: 'ayes:no_voice' }
    if (state?.outcome !== undefined || ayes.includes(ballot.voter)) return { ok: false, code: 'ayes:said' }
    const all = [...ayes, ballot.voter]
    return { ok: true, state: all.length === 2 ? { ayes: all, outcome: 'passed' } : { ayes: all } }
  },
  query: state => state ?? null,
}`

/** People who sign in on a log with a clock that the test moves. */
async function world(...names: string[]) {
  let time = Date.now()
  const now = () => time, host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const identities = names.map(() => createLogIdentity()), [creator] = identities
  const genesis = await createLog(host, {
    creator: creator!, creatorAccountId: names[0]!, createdAtMs: time, finality: notaryPolicy(host.info().voterId, { quietMs: SLACK, intervalMs: 0 }), trustedIssuers: [host.identity.publicKeyHex],
    settings: { council: { readers: 'public' } },
  })
  const device = async (i: number, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity: identities[i]!, host, store, syncIntervalMs: 0, now })
    open.push(app)
    await app.sync()
    return app
  }
  const all: LogApplicationSession[] = []
  /** Some time goes by, all that was written is final, and everybody has it. */
  const pass = async (ms = 10 * SLACK) => {
    time += ms
    for (let i = 0; i < 2; i++) { await host.vote(genesis.logId); for (const app of all) await app.sync(); time += 10 * SLACK }
  }
  for (const [i, name] of names.entries()) {
    all.push(await device(i))
    if (i === 0) await all[0]!.give({ who: '@signed-in', may: ['role:writer'], at: '/' })
    else await all[i]!.join({ accountId: name, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identities[i]!.publicKeyHex, accountId: name, issuedAtMs: time }) })
    await pass()
  }
  return { genesis, host, all, pass, device, now }
}
const outcomeOf = (app: LogApplicationSession, vote: string) => app.query<{ readonly outcome?: string } | null>(decisionTopic('council', vote), null)

it('goes from named governors to the votes of all members, and from there to a rule of their own, by its own decisions alone', async () => {
  const { genesis, all, pass, device } = await world('ann', 'ben', 'cem', 'dan', 'eve')
  const [ann, ben, cem, dan, eve] = all as [LogApplicationSession, LogApplicationSession, LogApplicationSession, LogApplicationSession, LogApplicationSession]
  const ledger = await ann.cas.put(utf8('export default { reduce: s => ({ ok: true, state: s }), query: s => s }'), [], 'public')
  await ann.bindTopic({ topic: 'ledger', module: `cas:sha256-${ledger}`, initialState: null, config: { fee: 0 } })
  const standard = { module: (await seedStandardModules(ann.cas))['chronolog/votes']! }
  // How the members will decide, with voices that stand in a domain of their own, and who stands by
  const members: Enough = { of: ['@signed-in'], need: { part: [1, 2], of: 'voices' }, least: 3, voteMs: 2 * HOUR, waitMs: HOUR, votes: 'council', fallback: ['acct:ann', 'acct:ben', 'acct:cem'] }
  await ann.bindTopic({ ...standard, ...votesBinding('council', decidingOf(members, 1)) })
  await pass()
  const fees = async () => { await Promise.all(all.map(a => a.sync())); return all.map(a => (a.session.authority!.latest().registers.bindingOf('ledger')!.config as { fee: number }).fee) }
  const setFee = (app: LogApplicationSession, fee: number) => app.decided(() => app.rebindTopic({ topic: 'ledger', module: `cas:sha256-${ledger}`, config: { fee } }))
  /** Whoever changes the rules, or what the ledger and the votes run, takes their agreement. */
  const governs = (enough: Enough): RuleParams => ({ at: '/', may: ['govern', 'bind'], ways: [agree(enough)] })

  // Named governors, more than two thirds, with a notice
  const named = await ann.rule(governs({ of: ['acct:ann', 'acct:ben', 'acct:cem'], need: { part: [2, 3], of: 'all' }, waitMs: HOUR }))
  expect(named.proposal).toBeNull()
  await pass()

  // They decide that the members decide. It holds after the notice, and anybody carries it out
  const { id: byMembers, proposal: first } = await ann.rule({ ...governs(members), instead: named.id })
  await pass()
  await expect(dan.voice(first!.proposalId, 'yes')).rejects.toMatchObject({ code: 'AUTHORITY_UNAUTHORIZED' })
  expect(await ben.voice(first!.proposalId, 'yes')).toMatchObject({ applied: false })
  await pass()
  const { dueMs } = await cem.voice(first!.proposalId, 'yes')
  expect(dueMs).toBeGreaterThan(cem.session.nowMs())
  await pass()
  await expect(dan.carryOut(first!.proposalId)).rejects.toMatchObject({ code: 'AUTHORITY_PROPOSAL_WAITS' })
  expect(dan.rules().map(({ id }) => id)).toEqual([named.id])
  await pass(HOUR)
  expect(await dan.carryOut(first!.proposalId)).toMatchObject({ applied: true })
  await pass()
  expect(eve.rules()).toMatchObject([{ id: byMembers, ways: [{ agree: { of: ['@signed-in'], votes: 'council' } }] }])

  // The members decide by the standard program, with voices that stand outside the authority: a fee, and one that is refused
  const size = () => ann.session.authority!.latest().registers.proposals.size, before = eve.session.authority!.latest().timeMs
  const [fee, no] = [(await setFee(ann, 5))!, await eve.propose([{ relation: 'words', at: '/', name: 'guest', may: ['read'] }])]
  await pass()
  const voteOf = (id: string) => ann.session.authority!.latest().registers.proposals.get(id)!.ballots[0]!.vote!
  const [v1, v2] = [voteOf(fee.proposalId), voteOf(no.proposalId)], asked = ann.session.authority!.latest().timeMs
  expect([size(), asked > before]).toEqual([2, true])
  for (const [app, one, two] of [[ann, 'yes', 'no'], [dan, 'yes', 'no'], [eve, 'no', 'yes']] as const) { await app.voice(fee.proposalId, one); await app.voice(no.proposalId, two) }
  await cem.voice(fee.proposalId, { for: cem.voterOf('/', 'acct:dan') })
  await pass()
  // None of that is in the authority, and it is counted once the time is over
  expect(ann.session.authority!.latest().timeMs).toBe(asked)
  await expect(ben.carryOut(fee.proposalId)).rejects.toMatchObject({ code: 'votes:open' })
  await pass(2 * HOUR)
  for (const id of [fee.proposalId, no.proposalId]) { expect(await ann.carryOut(id)).toMatchObject({ applied: false }); await pass() }
  expect([await outcomeOf(eve, v1), await outcomeOf(eve, v2)]).toMatchObject([{ outcome: 'passed', yes: 3, no: 1, people: 5 }, { outcome: 'refused', yes: 1, no: 2 }])
  expect((await ann.carryOut(fee.proposalId)).dueMs).toBeGreaterThan(ann.session.nowMs())
  expect(await ann.carryOut(no.proposalId)).toMatchObject({ applied: true })
  await pass()
  expect([size(), await fees(), eve.words().has('guest')]).toEqual([1, [0, 0, 0, 0, 0], false])
  await pass(HOUR)
  expect(await eve.carryOut(fee.proposalId)).toMatchObject({ applied: true })
  await pass()
  expect(await fees()).toEqual([5, 5, 5, 5, 5])

  // The members put a program of their own in its place
  const ayes = { topic: votesTopics('council'), module: `cas:sha256-${await dan.cas.put(utf8(AYES), [], 'public')}`, config: { instanceCommands: ['aye'] } }
  const other = (await dan.decided(() => dan.rebindTopic(ayes)))!
  await pass()
  for (const app of [ann, ben, dan, eve]) await app.voice(other.proposalId, 'yes')
  // Not by its own rule: two ayes say nothing yet
  await expect(ann.write(decisionTopic('council', voteOf(other.proposalId)), 'aye', null).then(w => w.materialized())).resolves.toMatchObject({ outcome: 'rejected' })
  await pass(2 * HOUR)
  await ann.carryOut(other.proposalId)
  await pass()
  await ann.carryOut(other.proposalId)
  await pass(HOUR)
  expect(await ben.carryOut(other.proposalId)).toMatchObject({ applied: true })
  await pass()

  // … and that one decides the next change
  const next = (await setFee(ben, 7))!
  await pass()
  const vote = voteOf(next.proposalId)
  for (const app of [dan, eve]) { expect((await (await app.write(decisionTopic('council', vote), 'aye', null)).materialized()).outcome).toBe('accepted'); await pass() }
  expect((await ann.carryOut(next.proposalId)).dueMs).toBeGreaterThan(ann.session.nowMs())
  await pass(HOUR)
  expect(await cem.carryOut(next.proposalId)).toMatchObject({ applied: true })
  await pass()
  expect(await fees()).toEqual([7, 7, 7, 7, 7])

  // Whoever comes now finds the same, from the same genesis
  const fresh = await device(3)
  expect([fresh.genesis.logId, fresh.rules(), (fresh.session.authority!.latest().registers.bindingOf('ledger')!.config)]).toEqual([genesis.logId, eve.rules(), { fee: 7 }])
}, 120_000)

it('says who confirms accounts, and its signers take off one whose key was stolen', async () => {
  const { genesis, host, all: [ann, ben], pass } = await world('ann', 'ben') as Awaited<ReturnType<typeof world>> & { all: [LogApplicationSession, LogApplicationSession] }
  const first = `pid:${host.identity.id}`, second = `pid:${createLogIdentity().id}`
  const issuers = (app: LogApplicationSession) => app.powers().filter(power => power.may.includes('vouch')).map(power => power.who).sort()
  expect([issuers(ann), await ann.decided(() => ann.give({ who: second, may: ['vouch'], at: '/' }))]).toEqual([[first], null])
  await pass()
  expect(issuers(ben)).toEqual([first, second].sort())
  // Two of the owner's keys do it at once (`authority-decides.test.ts`), one alone after some days in which another could say no
  const { dueMs } = await ann.changeSigners([{ distrust: [host.identity.id] }])
  await pass()
  expect(issuers(ann)).toHaveLength(2)
  await pass(dueMs! - ann.session.nowMs())
  await pass()
  expect([issuers(ann), issuers(ben), ben.can('write')]).toEqual([[second], [second], true])
  const late = createLogIdentity(), app = await LogApplicationSession.open({ genesis, identity: late, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now: () => ann.session.nowMs() })
  open.push(app)
  await expect(app.join({ accountId: 'late', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: late.publicKeyHex, accountId: 'late', issuedAtMs: ann.session.nowMs() }) })).rejects.toThrow('AUTHORITY_SELF_ADMISSION_REJECTED')
}, 60_000)
