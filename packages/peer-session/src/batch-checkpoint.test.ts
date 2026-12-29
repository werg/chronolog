// A device that starts a batch program's domain from a checkpoint needs nothing of what the domain began with (docs/BATCH_PROGRAMS.md); one that folds it from the start does.
import { readFileSync } from 'node:fs'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, decodeCasNode, MemoryBytesStore } from '@chronolog/records'
import { afterAll, expect, it, onTestFinished } from 'vitest'
import { config, genesis as rows, pay } from '../../materializer/src/batch-program.test-support.js'
import { handedOver, saidBy } from './checkpoint-state-fixture.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { give, said } from './entries.fixture.js'
import { memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { batchConfig, createLog, createLogIdentity, LogService, LogSession, putGenesis } from './index.js'
import { giveVotes } from './votes.fixture.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const TOPICS = ['t0', 't1', 't2'], WASM = new Uint8Array(readFileSync(new URL('../../materializer/src/fixtures/batch-program/program.wasm', import.meta.url)))
const sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })
const amount = (n: number): Uint8Array => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, BigInt(n), true); return out }
const balance = async (s: LogSession, name: string): Promise<number> => {
  const bytes = await s.query('t0', { name: 'fixture/read/1', ask: utf8(name) }) as Uint8Array
  return bytes.length === 0 ? 0 : Number(new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0, true))
}

it('a device that starts from a checkpoint does without what the domain began with, and one with no checkpoint waits for it', async () => {
  const clock = { t: 1_800_000_000_000 }, now = () => clock.t, owner = createLogIdentity()
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(service, { creator: owner, finality: { signers: { roles: ['owner'] }, quietMs: 100, intervalMs: 0 } })
  const device = (identity: typeof owner, host: LogService | null) => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const s = new LogSession({ logId: genesis.logId, genesis, identity, host, modules: { cas, sandbox }, now })
    onTestFinished(() => s.close())
    return { s, cas }
  }
  const sync = async () => { for (let i = 0; i < 4; i++) { clock.t += 200; await a.syncWithHost() } }
  const { s: a, cas } = device(owner, service)
  await a.bootFromHost()
  // So many rows that they lie in several parts
  const people = Array.from({ length: 6_000 }, (_, i) => `person number ${i}`), began = await putGenesis(cas, rows(people.map(p => [utf8(p), amount(1_000)] as const)))
  const root = await cas.getRaw(began.slice('cas:sha256-'.length), 'public')
  expect(decodeCasNode(root!).links.length).toBeGreaterThan(1)
  expect(await a.bindTopic({ topic: TOPICS, module: `cas:sha256-${await cas.put(WASM, [], 'public')}`, interpreter: 'batch', config: batchConfig(config({ split: BigInt(TOPICS.length) })), initialState: began })).toMatchObject({ ok: true })
  await sync()
  const send = async (n: number) => {
    const input = pay(people[0]!, people[1]!, n), bound = await a.boundOf('t0', input)
    expect((await a.authorCommand({ topic: bound!.topics[0]!.name, command: 'entry', input })).factId).toBeTruthy()
  }
  await send(30)
  await sync()
  const bundle = (await a.exportCheckpoint('/'))!, checkpoint = await saidBy(owner, bundle.base)

  const { s: fresh, cas: here } = device(createLogIdentity(), null)
  await give(fresh, AUTHORITY_DOMAIN, a.heldEntries(AUTHORITY_DOMAIN)!)
  await giveVotes(a, fresh)
  expect(await fresh.installCheckpoints([handedOver(fresh, checkpoint, bundle)])).toEqual({ installed: ['/'], refused: [] })
  // What the state holds comes from whoever has it, when it is asked for
  const [left, right] = memoryFrameLanePair(), stop = new AbortController(), reads = (): boolean => true
  onTestFinished(() => { stop.abort() })
  for (const [session, lane, initiator] of [[a, left, true], [fresh, right, false]] as const) new PeerFactLink({ session, lane, peerMayRead: reads, selfReads: reads, initiator, signal: stop.signal }).start()
  expect([await balance(fresh, people[0]!), await balance(fresh, people[1]!)]).toEqual([970, 1_030])
  // It goes on from there
  await send(5)
  await give(fresh, '/', a.heldEntries('/')!.filter(({ entry }) => said(entry).head.at! > bundle.base.throughMs))
  expect([await balance(fresh, people[0]!), await balance(fresh, people[1]!)]).toEqual([965, 1_035])
  expect(await here.getRaw(began.slice('cas:sha256-'.length), 'public')).toBeNull()

  // The same device without a checkpoint: it has the program and every entry
  const { s: whole, cas: its } = device(createLogIdentity(), null)
  for (const encoded of bundle.programs) { const { bytes, links } = decodeCasNode(encoded); await its.put(bytes, links, 'public') }
  await give(whole, AUTHORITY_DOMAIN, a.heldEntries(AUTHORITY_DOMAIN)!)
  await giveVotes(a, whole)
  await give(whole, '/', a.heldEntries('/')!)
  expect(whole.interruptedFolds.get('/')).toMatchObject({ reason: 'missing-content', missing: [began.slice('cas:sha256-'.length)], message: expect.stringContaining('BIND_CONTENT_MISSING:t0') as string })
  // It shows nothing meanwhile, and not that nobody has anything
  await expect(balance(whole, people[0]!)).rejects.toThrow('SESSION_TOPIC_NOT_QUERYABLE')
})
