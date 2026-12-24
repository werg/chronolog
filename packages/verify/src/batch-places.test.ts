// docs/FINALITY.md, "Histories by topic", with a batch program: four voters settle the topics that the program names, in the turns it names them.
import { readFileSync } from 'node:fs'
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { admitAs, batchConfig, buildLogGenesis, committeePolicy, createLogIdentity, LogSession, putGenesis, reconcilePeerSessions } from '@chronolog/peer-session'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterAll, describe, expect, it } from 'vitest'
import { chase, config, genesis as rows, give as pays, pay } from '../../materializer/src/batch-program.test-support.js'
import { give, held } from '../../peer-session/src/entries.fixture.js'
import { loadCommitteeEngine } from '../../peer-session/src/native.js'
import { giveVotes } from '../../peer-session/src/votes.fixture.js'

const DOMAIN = 'bank', TOPICS = ['t0', 't1', 't2', 't3', 't4', 't5'], START = 1_766_400_000_000, HOUR = 3_600_000
const WASM = new Uint8Array(readFileSync(new URL('../../materializer/src/fixtures/batch-program/program.wasm', import.meta.url)))
const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = new QuickJsSandbox()
afterAll(() => { sandbox.dispose() })
const PEOPLE = ['ada', 'ben', 'cleo', 'dora', 'emil', 'fay', 'gus', 'hal']
const amount = (n: number): Uint8Array => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, BigInt(n), true); return out }
const own = config({ split: BigInt(TOPICS.length) })

/** Four voters, and somebody who may only read the log. The program is bound before anything else. */
async function world() {
  const clock = { t: START + 10 * 60_000 }, owner = createLogIdentity(), k = Array.from({ length: 4 }, () => createLogIdentity()), guest = createLogIdentity(), ids = k.map(x => x.publicKeyHex)
  const { genesis, entries } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: committeePolicy(ids, 'majority', { slackMs: 1_000, intervalMs: 0 }),
    domains: [{ domain: DOMAIN, isDefaultDomain: true, topics: TOPICS, factFuel: 10_000_000, finality: committeePolicy(ids, 'majority', { settles: 'topics' }) }],
    initialAuthority: [...k.flatMap((x, i) => admitAs(x.publicKeyHex, 'writer', `voter-${i}`)), ...admitAs(guest.publicKeyHex, 'reader')],
  })
  const module = `cas:sha256-${await cas.put(WASM, [], 'public')}`
  const open = (identity: typeof owner) => LogSession.open({
    logId: genesis.logId, genesis, identity, domains: genesis.domains, modules: { cas, sandbox }, now: () => clock.t, store: new MemoryBytesStore(), engine: loadCommitteeEngine,
  })
  const [writer, reader, ...voters] = await Promise.all([owner, guest, ...k].map(open)) as [LogSession, LogSession, ...LogSession[]], all = [writer, reader, ...voters]
  for (const s of all) await give(s, 'authority', entries)
  clock.t += 1
  expect(await writer.bindTopic({ domain: DOMAIN, topic: TOPICS, module, interpreter: 'batch', config: batchConfig(own), initialState: await putGenesis(cas, rows(PEOPLE.map(p => [utf8(p), amount(1_000)] as const))) })).toMatchObject({ ok: true })
  await gossip(all)
  return { clock, writer, reader, voters, all, module }
}
type World = Awaited<ReturnType<typeof world>>

async function gossip(sessions: readonly LogSession[]): Promise<void> {
  for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
}
async function send(s: LogSession, input: Uint8Array): Promise<string> {
  const bound = await s.boundOf(DOMAIN, 't0', input)
  return (await s.authorCommand({ domain: DOMAIN, topic: bound!.topics[0]!.name, command: 'entry', input })).factId
}
const topicOf = async (s: LogSession, name: string) => (await s.boundOf(DOMAIN, 't0', chase(utf8(name))))!.topics[0]!.name
const balances = async (s: LogSession) => Object.fromEntries(await Promise.all(PEOPLE.map(async p => {
  const bytes = await s.query(DOMAIN, 't0', { name: 'fixture/read/1', ask: utf8(p) }) as Uint8Array
  return [p, bytes.length === 0 ? 0 : Number(new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0, true))] as const
})))
async function until({ clock }: World, sessions: readonly LogSession[], done: () => boolean, ms = 100, turns = 400): Promise<number> {
  const from = clock.t
  for (let turn = 0; turn < turns; turn++) {
    if (done()) return clock.t - from
    clock.t += ms
    for (const s of sessions) await s.publishVotes()
    await new Promise(r => setTimeout(r, 5))
    await gossip(sessions)
  }
  throw new Error(`not in ${turns} turns: ${JSON.stringify(sessions.map(s => [s.finality('authority').finalThroughMs, s.finality(DOMAIN).finalThroughMs, s.votingError ?? null]))}`)
}
const is = (sessions: readonly LogSession[], status: string, ...ids: readonly string[]) => () => sessions.every(s => ids.every(id => s.factStatus(DOMAIN, id) === status))
const lasts = (sessions: readonly LogSession[], ...ids: readonly string[]) => () => sessions.every(s => ids.every(id => s.lasts(DOMAIN, id)))
/** Until the program that is bound was there when the voters of this hour were fixed. */
async function nextPeriod(w: World): Promise<void> {
  w.clock.t = Math.ceil((w.clock.t + 300_000) / HOUR) * HOUR + 1_000
}

describe('a batch program in a domain that settles each topic by itself', () => {
  it('says which topics an entry writes: a payment lasts after one exchange, also by somebody without a right to write in the log', async () => {
    const w = await world()
    await nextPeriod(w)
    const first = await send(w.reader, pays('ada', 'ben', 1_000))
    await gossip(w.all)
    expect(await until(w, w.all, lasts(w.all, first))).toBeLessThanOrEqual(1_500)
    // What has just come in can be spent
    const second = await send(w.writer, pays('ben', 'cleo', 1_500))
    await gossip(w.all)
    expect(await until(w, w.all, lasts(w.all, second))).toBeLessThanOrEqual(500)
    for (const s of w.all) expect(await balances(s)).toMatchObject({ ada: 0, ben: 500, cleo: 2_500 })
    await until(w, w.all, is(w.all, 'final', first, second), 1_000)
  }, 60_000)

  it('one that looks at what others may still add to is in as fast, and lasts from the closing on', async () => {
    const w = await world()
    await nextPeriod(w)
    const from = PEOPLE[0]!, topic = await topicOf(w.writer, from), others = await Promise.all(PEOPLE.map(async p => [p, await topicOf(w.writer, p)] as const))
    const id = await send(w.writer, pay(from, others.find(([, t]) => t !== topic)![0], 10))
    await gossip(w.all)
    await until(w, w.all, is(w.all, 'accepted', id))
    expect(w.all.map(s => s.lasts(DOMAIN, id))).toEqual(w.all.map(() => false))
    expect(await until(w, w.all, is(w.all, 'final', id), 1_000)).toBeLessThanOrEqual(63_000)
  }, 60_000)

  it('goes by another program only from the next period on, so none that somebody has not heard of changes what is in', async () => {
    const w = await world(), [a, b, ...rest] = w.voters as [LogSession, LogSession, ...LogSession[]]
    await nextPeriod(w)
    const bound = w.writer.bindings()[0]!
    // Bound before the payment is written, and two of four voters don't know it
    const fee = { topics: TOPICS, module: w.module, interpreter: 'batch', config: batchConfig(config({ split: BigInt(TOPICS.length), fee: 1n })) }
    expect(await w.writer.rebindTopic({ topic: TOPICS, ...fee })).toMatchObject({ ok: true })
    const next = w.writer.bindings()[0]!
    expect(next.programHash).not.toBe(bound.programHash)
    await gossip([w.writer, a, b])
    w.clock.t += 50
    const id = await send(w.reader, pays('ada', 'ben', 100))
    // The payment goes to all, and what the authority said to nobody new
    for (const s of w.voters) await give(s, DOMAIN, [held(w.reader, DOMAIN, id)!])
    for (let turn = 0; turn < 20 && !lasts([...rest, w.reader], id)(); turn++) {
      w.clock.t += 100
      for (const s of w.voters) await s.publishVotes()
      await new Promise(r => setTimeout(r, 5))
      for (const s of [...rest, w.reader]) for (const t of [a, b]) await giveVotes(s, t, ['authority', DOMAIN])
      for (const s of [a, b]) for (const t of [...rest, w.reader]) await giveVotes(s, t, ['authority', DOMAIN])
      await gossip([...rest, w.reader])
    }
    expect(w.reader.lasts(DOMAIN, id)).toBe(true)
    expect(w.reader.bindings()[0]!.programHash).toBe(bound.programHash)
    const before = await balances(w.reader)
    await gossip(w.all)
    await until(w, w.all, is(w.all, 'final', id), 1_000)
    for (const s of w.all) { expect(await balances(s)).toEqual(before); expect(s.getEngine(DOMAIN).programAt('t0')).toBe(bound.programHash) }
    await nextPeriod(w)
    await gossip(w.all)
    const later = await send(w.reader, pays('ben', 'ada', 1))
    await gossip(w.all)
    await until(w, w.all, lasts(w.all, later))
    for (const s of w.all) expect(s.getEngine(DOMAIN).programAt('t0')).toBe(next.programHash)
  }, 60_000)
})
