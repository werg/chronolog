/** What a checkpoint sends, and what a device gets along with it: a program or a part of the state goes over the line once, and never to who has it. */
import { type BytesStore, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { seedStandardModules } from '@chronolog/materializer/std-modules'
import { expect, it, onTestFinished, vi } from 'vitest'
import { SIGNED_AHEAD_ENTRIES } from './log-session-wire-limits.js'
import { LogApplicationSession } from './log-application.js'
import { GROUP, KEYS, page, writes } from './runs.fixture.js'

const EXECUTE = { policy: { mode: 'execute' } } as const
const PROGRAMS = [writes('/src/new', 'a new file'), writes('/src/other', 'another')]

it.each([['private', false], ['public', true]] as const)('a %s domain\'s next checkpoint sends what changed, and no program again', async (_, open) => {
  const p = await page(EXECUTE, PROGRAMS, false, { open }), put = vi.spyOn(p.host, 'putContent'), sent: number[] = [], names: string[] = []
  for (let n = 0; n < 4; n++) {
    await p.run(p.a, { program: n % 2 })
    await p.settle(p.a)
    put.mockClear()
    expect(await p.a.publishCheckpoint('os')).toHaveLength(1)
    const nodes = put.mock.calls.flatMap(([request]) => request.body.nodes)
    sent.push(nodes.reduce((sum, node) => sum + node.encoded.length, 0))
    names.push(...nodes.map(node => node.hash))
  }
  const { programs = [], first = [] } = (await p.host.getLatestCheckpoint(p.genesis.logId, 'os', p.a.session.reader('os')))!.bundle!
  expect(programs.length).toBeGreaterThan(20)
  expect(first.length).toBeGreaterThan(0)
  expect(names.filter(name => programs.includes(name))).toEqual([])
  // Each node once
  expect(new Set(names).size).toBe(names.length)
  // The third and the fourth write the same files again: a count changes, and the head. With the programs each came to 392 kB, or 100 kB in a public domain
  const [files, count] = open ? [6_500, 2_000] : [55_000, 2_800]
  for (const [n, most] of [files, files, count, count].entries()) expect(sent[n], `checkpoint ${n + 1} of ${sent.join(', ')} bytes`).toBeLessThan(most)
})

it.each([['private', false], ['public', true]] as const)('a new device of a %s domain gets the programs with the first answer, unless it has them', async (_, isPublic) => {
  const p = await page(EXECUTE, PROGRAMS, false, { open: isPublic })
  await p.run(p.a)
  await p.settle(p.a)
  await p.a.publishCheckpoint()
  const { programs = [], first = [] } = (await p.host.getLatestCheckpoint(p.genesis.logId, 'os', p.a.session.reader('os')))!.bundle!, standard = new Set<string>()
  const boot = vi.spyOn(p.host, 'boot'), content = vi.spyOn(p.host, 'getContent')
  const came = async () => (await boot.mock.results.at(-1)!.value as Awaited<ReturnType<typeof p.host.boot>>).content.map(node => node.hash)
  const open = async (store: BytesStore) => {
    boot.mockClear(); content.mockClear()
    const app = await LogApplicationSession.open({ genesis: p.genesis, identity: p.member, host: p.host, store, syncIntervalMs: 0, now: () => p.clock.t, derive: EXECUTE, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    app.session.setGroupKey(GROUP, KEYS[0]!)
    for (let i = 0; i < 3; i++) await app.sync()
    await app.caughtUp()
    expect(app.session.checkpointBaseOf('os')).toBeDefined()
    expect(await app.query('tool', null)).toMatchObject({ runs: expect.any(Number) as number })
    // Nothing of it is asked for by itself
    expect(content.mock.calls.flatMap(([, hashes]) => hashes).filter(hash => programs.includes(hash) || first.includes(hash))).toEqual([])
    return app
  }
  const store = new MemoryBytesStore()
  const fresh = await open(store)
  expect(await came()).toEqual(expect.arrayContaining([...programs, ...first]))
  await fresh.close()
  // Another device whose store has the release's programs, from another log say
  const other = new MemoryBytesStore()
  for (const ref of Object.values(await seedStandardModules(new ContentAddressedStore({ store: other })))) standard.add(ref.slice('cas:sha256-'.length))
  const seeded = await open(other)
  const got = await came()
  expect(got.filter(hash => standard.has(hash))).toEqual([])
  expect(got).toEqual(expect.arrayContaining(programs.filter(hash => !standard.has(hash))))
  await seeded.close()
  // One that comes back after so long that it starts from the newer state
  for (let i = 0; i <= SIGNED_AHEAD_ENTRIES; i++) await p.run(p.a, { commit: false })
  await p.settle(p.a)
  await p.a.publishCheckpoint()
  const back = await open(store)
  expect((await came()).filter(hash => programs.includes(hash))).toEqual([])
  expect(await back.query('tool', null)).toEqual(await p.a.query('tool', null))
})
