/**
 * What it costs to open a log this device has, by the log's length: a private log like a chat, all of
 * it settled but the last lines. A device starts from a state of its own fold (docs/CRDT_CONTRACT.md),
 * so rows read, envelopes opened, signatures checked and reducer calls must not grow with the log.
 *
 * The counters are gated (`BUDGET.savedLog`); CPU time is printed only. Prints one `SAVED_LOG` JSON line.
 */
import { hostOf } from '../../packages/materializer/src/sandbox.fixture.js'
import { perfCounters, utf8 } from '../../packages/canonical/src/index.js'
import { clearMLDSA65Memo } from '../../packages/protocol/src/primitives.js'
import { ContentAddressedStore, MemoryBytesStore } from '../../packages/records/src/index.js'
import { expect, it } from 'vitest'
import { notaryPolicy } from '../../packages/peer-session/src/log-anchors.js'
import { LogApplicationSession } from '../../packages/peer-session/src/log-application.js'
import { LogSession, createLog, createLogIdentity, generateEpochKey, groupEpoch } from '../../packages/peer-session/src/log-session.js'
import { LogService } from '../../packages/peer-session/src/log-service-runtime.js'
import { CountingBytesStore } from './page-harness.js'
import { BUDGET } from './budgets.js'
import { createInProcessSandbox } from '../../packages/materializer/src/reducer-host-local.js'

const LENGTHS = (process.env.BENCH_SAVED_LENGTHS ?? '20,200,800').split(',').map(Number)
const OPENS = Number(process.env.BENCH_SAVED_OPENS ?? 6)
const GROUP = 'c3'.repeat(32), SLACK = 60_000
const PROGRAM = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload].slice(-100) } }, query(state) { return state ?? [] } }'

async function saved(length: number) {
  let t = Date.now() - 86_400_000
  const now = () => t
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const identity = createLogIdentity(), key = generateEpochKey()
  const genesis = await createLog(service, {
    creator: identity, createdAtMs: t, initialGroups: [groupEpoch(GROUP, key)],
    finality: notaryPolicy(service.identity.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }),
    settings: { '/': { readers: { group: GROUP } } },
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity, host: service, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
  setup.setGroupKey(GROUP, key)
  await setup.bootFromHost()
  expect((await setup.bindTopic({ topic: 'notes', module: `cas:sha256-${await cas.put(utf8(PROGRAM), [], 'public')}`, initialState: [] })).ok).toBe(true)
  await setup.close()
  const store = new CountingBytesStore(), sandbox = createInProcessSandbox(), dispose = sandbox.dispose.bind(sandbox)
  sandbox.dispose = () => {}
  const open = () => LogApplicationSession.open({ genesis, identity, host: service, store, reducerHost: hostOf(sandbox), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
  const app = await open()
  app.session.setGroupKey(GROUP, key)
  await app.sync()
  for (let n = 0; n < length; n++) {
    await app.write('notes', 'add', { id: `n${n}`, text: `line ${n} of a chat, about as long as people write` })
    t += 1_000
    if (n % 50 !== 49 && n !== length - 1) continue
    await app.sync()
    await service.vote()
    t += SLACK + 1
    await service.vote()
    await app.sync()
    await app.sync()
  }
  expect(app.session.finality().finalCount).toBe(length)
  await app.close()

  const one = async () => {
    // As a page that starts: nothing is remembered from the last one
    clearMLDSA65Memo()
    store.resetCounts()
    const before = { ...perfCounters() }, cpu = process.cpuUsage()
    const app = await open()
    expect((await app.query<unknown[]>('notes', null)).length).toBe(Math.min(100, length))
    const { user, system } = process.cpuUsage(cpu), after = perfCounters()
    const of = (name: string) => (after[name] ?? 0) - (before[name] ?? 0)
    const did = { cpuMs: (user + system) / 1_000, rows: store.reads, readBytes: store.readBytes, verifies: of('mldsa65.verify'), reduces: of('vm.reduce'), written: store.writes }
    await app.close()
    return did
  }
  await one()
  const runs = []
  for (let i = 0; i < OPENS; i++) runs.push(await one())
  dispose()
  const { cpuMs: _, ...counted } = runs.at(-1)!
  return { cpuMs: Math.round(runs.map(r => r.cpuMs).sort((a, b) => a - b)[OPENS >> 1]!), ...counted }
}

it('opening a log this device has costs the same however long it is', async () => {
  const costs = new Map<number, Awaited<ReturnType<typeof saved>>>()
  for (const length of LENGTHS) costs.set(length, await saved(length))
  console.log('SAVED_LOG', JSON.stringify(Object.fromEntries(costs)))
  if (process.env.BENCH_UNGATED === '1') return
  for (const [length, did] of costs) for (const [name, most] of Object.entries(BUDGET.savedLog)) expect(did[name as keyof typeof did], `${name} at ${length} entries`).toBeLessThanOrEqual(most)
}, 3_600_000)
