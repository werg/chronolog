/** What a page with one place asks of it, and how much goes over the wire: no more than before a log could name several. */
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it, onTestFinished, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { connectLogService, createLogServiceHandler, openLogServiceHost } from './log-service.js'
import { sharedPolicy } from './log-anchors.js'
import { createLog, createLogIdentity, groupEpoch, LogSession, type LogPrincipalIdentity } from './log-session.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const GROUP = 'c5'.repeat(32), KEY = new Uint8Array(32).fill(5), LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'

/** Every step with its requests in order, and the most bytes up and down, in hundreds. `COST=1` prints what they are now. */
const COST: Readonly<Record<string, readonly [requests: string, up: number, down: number]>> = {
  'open the first time': ['boot getContent submitEntries submitEntries', 150, 224],
  'write': ['submitEntries newsSince pullAfter', 102, 8],
  'write in private': ['submitEntries newsSince pullAfter', 103, 8],
  'sync with nothing new': ['newsSince', 59, 3],
  'let a device in': ['submitEntries', 41, 8],
  // A new device names every standard program it holds when it boots: 19 bytes each
  'that device opens': ['boot submitEntries submitEntries', 169, 438],
  'give it the keys': ['newsSince pullAfter lockboxPresence storeLockboxes', 188, 115],
  'it reads': ['newsSince fetchLockbox newsSince', 121, 18],
  'make an invitation': ['submitEntries', 60, 8],
  'join with it': ['selfAdmit newsSince fetchLockbox', 224, 756],
  'change a role': ['submitEntries lockboxPresence storeLockboxes', 170, 113],
  'remove a device': ['submitEntries', 57, 8],
  'open again': ['boot pullAfter newsSince lockboxPresence', 180, 67],
}

it('opening, writing, letting in, joining and removing', async () => {
  const clock = { t: Date.now() }, now = () => clock.t, voter = createLogIdentity()
  const host = openLogServiceHost({ origins: ['https://service.test'], identity: voter, store: new MemoryBytesStore(), now }), serve = createLogServiceHandler(host)
  const owner = createLogIdentity(), genesis = await createLog(host, {
    creator: owner, createdAtMs: clock.t, initialGroups: [groupEpoch(GROUP, KEY)],
    // Votes come by the real clock, whichever step is under way then: `bench:check` counts them
    finality: sharedPolicy(voter.id, { quietMs: 3_600_000, intervalMs: 3_600_000 }),
    settings: { b: { readers: { group: GROUP } } },
  })
  let calls: { method: string; up: number; down: number }[] = []
  const api = connectLogService('https://service.test/log', { signals: false, fetch: async (url, init) => {
    const request = new Request(url, init), up = (await request.clone().arrayBuffer()).byteLength, response = (await serve(request))!
    calls.push({ method: new URL(url).pathname.split('/').at(-1)!, up, down: (await response.clone().arrayBuffer()).byteLength })
    return response
  } })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
  setup.setGroupKey(GROUP, KEY)
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`
  for (const topic of ['a', 'b']) expect((await setup.bindTopic({ topic, module, initialState: [] })).ok).toBe(true)
  await setup.close()
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    // Checkpoints come by time, whichever step is under way then: log-checkpoint.test.ts and `bench:check` count them
    const app = await LogApplicationSession.open({ genesis, identity, host: api, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    return app
  }
  const seen: Record<string, readonly [string, number, number]> = {}
  const cost = async <T>(name: string, step: () => Promise<T>): Promise<T> => {
    clock.t += 1_000; calls = []
    const answer = await step()
    seen[name] = [calls.map(c => c.method).join(' '), Math.ceil(calls.reduce((n, c) => n + c.up, 0) / 100), Math.ceil(calls.reduce((n, c) => n + c.down, 0) / 100)]
    return answer
  }
  const store = new MemoryBytesStore(), device = createLogIdentity(), guest = createLogIdentity()
  let a = await cost('open the first time', async () => { const app = await open(owner, store); app.session.setGroupKey(GROUP, KEY); await app.caughtUp(); return app })
  // A write goes out by itself, and what it came to at the service is read with it: a sync after it would be the step after these. Asked is only where something is new
  const write = async (topic: string) => {
    await a.write(topic, 'add', 'x'.repeat(500))
    await vi.waitFor(() => { expect(calls.filter(c => c.method === 'pullAfter')).toHaveLength(1) }, { timeout: 10_000, interval: 5 })
    await a.session.foldsHeld()
  }
  await cost('write', () => write('a'))
  await cost('write in private', () => write('b'))
  await cost('sync with nothing new', () => a.sync())
  await cost('let a device in', () => a.admit({ key: device.id, gives: [{ may: ['role:writer'] }] }))
  const b = await cost('that device opens', async () => { const app = await open(device); await app.caughtUp(); return app })
  await cost('give it the keys', () => a.sync())
  await cost('it reads', () => b.sync())
  const { token } = await cost('make an invitation', () => a.createInvite({ gives: [{ may: ['role:writer'], at: '/' }] }))
  const c = await open(guest)
  await cost('join with it', async () => { await c.join({ inviteToken: token }); await c.caughtUp() })
  await cost('change a role', () => a.give({ who: `pid:${device.id}`, may: ['role:reader'], at: '/' }))
  await cost('remove a device', () => a.removeDevice(device.id))
  await a.sync(); await a.close()
  a = await cost('open again', async () => { const app = await open(owner, store); await app.caughtUp(); return app })
  if (process.env['COST'] !== undefined) console.log(JSON.stringify(seen, null, 1))
  expect(Object.keys(seen)).toEqual(Object.keys(COST))
  for (const [name, [requests, up, down]] of Object.entries(COST)) {
    expect([name, seen[name]![0]]).toEqual([name, requests])
    expect(seen[name]![1], `${name}: up`).toBeLessThanOrEqual(up)
    expect(seen[name]![2], `${name}: down`).toBeLessThanOrEqual(down)
  }
}, 60_000)
